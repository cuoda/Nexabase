import { ConflictException, Injectable, InternalServerErrorException, UnauthorizedException, } from '@nestjs/common';

import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import type { Response } from 'express';

import * as bcrypt from 'bcrypt';
import { randomBytes, randomUUID, timingSafeEqual } from 'crypto';

import slugify from 'slugify';
import { eq } from 'drizzle-orm';

import { COOKIE_KEYS } from '@nexabase/constants';
import { DrizzleService } from '../db/drizzle.service';
import { organizations, orgMembers, users } from '../db/schema';

import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';

import type { JwtPayload } from '@nexabase/types';

@Injectable()
export class AuthService {
  constructor(
    private readonly drizzle: DrizzleService,
    private readonly jwtService: JwtService,
    private readonly configService: ConfigService,
  ) {
  }

  // ==========================================
  // Configuration
  // ==========================================

  setTokenCookies(
    res: Response,
    tokens: {
      accessToken: string;
      refreshToken: string;
    },
  ) {
    const options = this.getCookieOptions();

    res.cookie( COOKIE_KEYS.ACCESS_TOKEN, tokens.accessToken, {
      ...options,
      maxAge: 15 * 60 * 1000,
    } );

    res.cookie( COOKIE_KEYS.REFRESH_TOKEN, tokens.refreshToken, {
      ...options,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    } );
  }

  // ==========================================
  // Cookie Helpers
  // ==========================================

  clearTokenCookies( res: Response ) {
    const options = this.getCookieOptions();

    res.clearCookie( COOKIE_KEYS.ACCESS_TOKEN, options );
    res.clearCookie( COOKIE_KEYS.REFRESH_TOKEN, options );
  }

  generateOAuthState(): string {
    return randomBytes( 32 ).toString( 'hex' );
  }

  verifyOAuthState(
    receivedState: string,
    storedState: string,
  ): boolean {
    if ( ! receivedState || ! storedState ) {
      return false;
    }

    const received = Buffer.from( receivedState );
    const stored = Buffer.from( storedState );

    if ( received.length !== stored.length ) {
      return false;
    }

    return timingSafeEqual( received, stored );
  }

  // ==========================================
  // OAuth State Helpers
  // ==========================================

  async register( dto: RegisterDto ) {
    const [ existingUser ] = await this.drizzle.db
      .select()
      .from( users )
      .where( eq( users.email, dto.email ) )
      .limit( 1 );

    if ( existingUser ) {
      throw new ConflictException( 'Email already in use' );
    }

    const passwordHash = await bcrypt.hash( dto.password, 12 );

    const userId = randomUUID();
    const orgId = randomUUID();

    const userInsert = this.drizzle.db
      .insert( users )
      .values( {
                 id: userId,
                 email: dto.email,
                 name: dto.name,
                 passwordHash,
               } );

    const orgInsert = this.drizzle.db
      .insert( organizations )
      .values( {
                 id: orgId,
                 name: `${ dto.name }'s org`,
                 slug: this.generateOrgSlug( dto.name! ),
               } );

    const memberInsert = this.drizzle.db
      .insert( orgMembers )
      .values( {
                 orgId,
                 userId,
                 role: 'admin',
               } );

    try {
      await this.drizzle.db.batch( [
                                     userInsert,
                                     orgInsert,
                                     memberInsert,
                                   ] );
    } catch ( error ) {
      if ( this.isUniqueConstraintError( error ) ) {
        throw new ConflictException( 'Email or organization slug already exists' );
      }

      throw error;
    }

    return this.signTokens( userId, dto.email );
  }

  async login( dto: LoginDto ) {
    const [ user ] = await this.drizzle.db
      .select()
      .from( users )
      .where( eq( users.email, dto.email ) )
      .limit( 1 );

    if ( ! user || ! user.passwordHash ) {
      throw new UnauthorizedException( 'Invalid credentials' );
    }

    const passwordMatch = await bcrypt.compare(
      dto.password,
      user.passwordHash,
    );

    if ( ! passwordMatch ) {
      throw new UnauthorizedException( 'Invalid credentials' );
    }

    return this.signTokens( user.id, user.email );
  }

  // ==========================================
  // Organization Slug
  // ==========================================

  async refreshTokens( refreshToken: string ) {
    if ( ! refreshToken ) {
      throw new UnauthorizedException( 'Refresh token missing' );
    }

    const refreshSecret = this.getConfig( 'JWT_REFRESH_SECRET' );

    try {
      const payload = this.jwtService.verify<JwtPayload>(
        refreshToken,
        {
          secret: refreshSecret,
        },
      );

      if ( ! payload.sub || ! payload.email ) {
        throw new UnauthorizedException( 'Invalid refresh token' );
      }

      const [ user ] = await this.drizzle.db
        .select()
        .from( users )
        .where( eq( users.id, payload.sub ) )
        .limit( 1 );

      if ( ! user ) {
        throw new UnauthorizedException( 'User not found' );
      }

      return this.signTokens( user.id, user.email );
    } catch ( error ) {
      if ( error instanceof UnauthorizedException ) {
        throw error;
      }

      throw new UnauthorizedException( 'Invalid refresh token' );
    }
  }

  // ==========================================
  // Database Error Helpers
  // ==========================================

  async handleOAuthUser( profile: {
    email: string;
    name: string;
    avatarUrl: string | null;
  } ) {
    if ( ! profile.email ) {
      throw new UnauthorizedException(
        'Verified email is required',
      );
    }

    const [ existingUser ] = await this.drizzle.db
      .select()
      .from( users )
      .where( eq( users.email, profile.email ) )
      .limit( 1 );

    if ( existingUser ) {
      return this.signTokens(
        existingUser.id,
        existingUser.email,
      );
    }

    const userId = randomUUID();
    const orgId = randomUUID();

    const userInsert = this.drizzle.db
      .insert( users )
      .values( {
                 id: userId,
                 email: profile.email,
                 name: profile.name,
                 avatarUrl: profile.avatarUrl,
                 passwordHash: null,
               } );

    const orgInsert = this.drizzle.db
      .insert( organizations )
      .values( {
                 id: orgId,
                 name: `${ profile.name }'s org`,
                 slug: this.generateOrgSlug( profile.name ),
               } );

    const memberInsert = this.drizzle.db
      .insert( orgMembers )
      .values( {
                 orgId,
                 userId,
                 role: 'admin',
               } );

    try {
      await this.drizzle.db.batch( [
                                     userInsert,
                                     orgInsert,
                                     memberInsert,
                                   ] );
    } catch ( error ) {
      // Handle concurrent OAuth registration.
      const [ user ] = await this.drizzle.db
        .select()
        .from( users )
        .where( eq( users.email, profile.email ) )
        .limit( 1 );

      if ( user ) {
        return this.signTokens( user.id, user.email );
      }

      throw error;
    }

    return this.signTokens( userId, profile.email );
  }

  // ==========================================
  // JWT Helpers
  // ==========================================

  getGoogleAuthUrl( state: string ) {
    const params = new URLSearchParams( {
                                          client_id: this.getConfig( 'GOOGLE_CLIENT_ID' ),
                                          redirect_uri: this.getConfig( 'GOOGLE_CALLBACK_URL' ),
                                          response_type: 'code',
                                          scope: 'openid email profile',
                                          access_type: 'offline',
                                          state,
                                        } );

    return `https://accounts.google.com/o/oauth2/v2/auth?${ params.toString() }`;
  }

  // ==========================================
  // Register
  // ==========================================

  async handleGoogleCallback( code: string ) {
    if ( ! code ) {
      throw new UnauthorizedException(
        'Google authorization code missing',
      );
    }

    const tokenRes = await fetch(
      'https://oauth2.googleapis.com/token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams( {
                                     code,
                                     client_id: this.getConfig( 'GOOGLE_CLIENT_ID' ),
                                     client_secret: this.getConfig( 'GOOGLE_CLIENT_SECRET' ),
                                     redirect_uri: this.getConfig( 'GOOGLE_CALLBACK_URL' ),
                                     grant_type: 'authorization_code',
                                   } ),
      },
    );

    if ( ! tokenRes.ok ) {
      throw new UnauthorizedException(
        'Google token exchange failed',
      );
    }

    const tokenData = ( await tokenRes.json() ) as {
      access_token?: string;
    };

    if ( ! tokenData.access_token ) {
      throw new UnauthorizedException(
        'Google access token missing',
      );
    }

    const profileRes = await fetch(
      'https://www.googleapis.com/oauth2/v3/userinfo',
      {
        headers: {
          Authorization: `Bearer ${ tokenData.access_token }`,
        },
      },
    );

    if ( ! profileRes.ok ) {
      throw new UnauthorizedException(
        'Google profile fetch failed',
      );
    }

    const profile = ( await profileRes.json() ) as {
      email?: string;
      email_verified?: boolean;
      name?: string;
      picture?: string;
    };

    if ( ! profile.email || ! profile.email_verified ) {
      throw new UnauthorizedException(
        'Google email is not verified',
      );
    }

    if ( ! profile.name ) {
      throw new UnauthorizedException(
        'Google profile name missing',
      );
    }

    return this.handleOAuthUser( {
                                   email: profile.email,
                                   name: profile.name,
                                   avatarUrl: profile.picture ?? null,
                                 } );
  }

  // ==========================================
  // Login
  // ==========================================

  getGithubAuthUrl( state: string ) {
    const params = new URLSearchParams( {
                                          client_id: this.getConfig( 'GITHUB_CLIENT_ID' ),
                                          redirect_uri: this.getConfig( 'GITHUB_CALLBACK_URL' ),
                                          scope: 'read:user user:email',
                                          state,
                                        } );

    return `https://github.com/login/oauth/authorize?${ params.toString() }`;
  }

  // ==========================================
  // Refresh Tokens
  // ==========================================

  async handleGithubCallback( code: string ) {
    if ( ! code ) {
      throw new UnauthorizedException(
        'GitHub authorization code missing',
      );
    }

    const tokenRes = await fetch(
      'https://github.com/login/oauth/access_token',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify( {
                                client_id: this.getConfig( 'GITHUB_CLIENT_ID' ),
                                client_secret: this.getConfig( 'GITHUB_CLIENT_SECRET' ),
                                code,
                                redirect_uri: this.getConfig( 'GITHUB_CALLBACK_URL' ),
                              } ),
      },
    );

    if ( ! tokenRes.ok ) {
      throw new UnauthorizedException(
        'GitHub token exchange failed',
      );
    }

    const tokenData = ( await tokenRes.json() ) as {
      access_token?: string;
      error?: string;
    };

    if ( ! tokenData.access_token ) {
      throw new UnauthorizedException(
        tokenData.error ?? 'GitHub access token missing',
      );
    }

    const headers = {
      Authorization: `Bearer ${ tokenData.access_token }`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    };

    const profileRes = await fetch(
      'https://api.github.com/user',
      { headers },
    );

    if ( ! profileRes.ok ) {
      throw new UnauthorizedException(
        'GitHub profile fetch failed',
      );
    }

    const profile = ( await profileRes.json() ) as {
      name: string | null;
      login: string;
      avatar_url: string | null;
    };

    const emailRes = await fetch(
      'https://api.github.com/user/emails',
      { headers },
    );

    if ( ! emailRes.ok ) {
      throw new UnauthorizedException(
        'GitHub email fetch failed',
      );
    }

    const emails = ( await emailRes.json() ) as {
      email: string;
      primary: boolean;
      verified: boolean;
    }[];

    const email = emails.find(
      ( item ) => item.primary && item.verified,
    )?.email;

    if ( ! email ) {
      throw new UnauthorizedException(
        'No verified primary GitHub email found',
      );
    }

    return this.handleOAuthUser( {
                                   email,
                                   name: profile.name ?? profile.login,
                                   avatarUrl: profile.avatar_url ?? null,
                                 } );
  }

  // ==========================================
  // OAuth User Helper
  // ==========================================

  private getConfig( key: string ): string {
    const value = this.configService.get<string>( key );

    if ( ! value ) {
      throw new InternalServerErrorException(
        `Missing environment variable: ${ key }`,
      );
    }

    return value;
  }

  // ==========================================
  // Google OAuth
  // ==========================================

  private getCookieOptions() {
    const isProduction =
      this.configService.get<string>( 'NODE_ENV' ) === 'production';

    return {
      httpOnly: true,
      secure: isProduction,
      sameSite: 'lax' as const,
      path: '/',
    };
  }

  private generateOrgSlug( name: string ): string {
    const base = slugify( `${ name }-org`, {
      lower: true,
      strict: true,
    } );

    const suffix = randomBytes( 6 ).toString( 'hex' );

    return `${ base }-${ suffix }`;
  }

  // ==========================================
  // GitHub OAuth
  // ==========================================

  private isUniqueConstraintError( error: unknown ): boolean {
    if ( ! error || typeof error !== 'object' ) {
      return false;
    }

    const err = error as {
      code?: string;
      cause?: unknown;
    };

    if ( err.code === '23505' ) {
      return true;
    }

    return err.cause
      ? this.isUniqueConstraintError( err.cause )
      : false;
  }

  private signTokens( userId: string, email: string ) {
    const payload = {
      sub: userId,
      email,
    };

    const accessToken = this.jwtService.sign( payload, {
      secret: this.getConfig( 'JWT_ACCESS_SECRET' ),
      expiresIn: this.getConfig( 'JWT_ACCESS_EXPIRES_IN' ) as any,
    } );

    const refreshToken = this.jwtService.sign( payload, {
      secret: this.getConfig( 'JWT_REFRESH_SECRET' ),
      expiresIn: this.getConfig( 'JWT_REFRESH_EXPIRES_IN' ) as any,
    } );

    return {
      accessToken,
      refreshToken,
    };
  }
}
