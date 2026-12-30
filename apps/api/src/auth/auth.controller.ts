import {
  Body,
  Controller,
  Get,
  HttpCode,
  Post,
  Query,
  Redirect,
  Req,
  Res,
  UnauthorizedException,
  UseGuards
} from "@nestjs/common";
import { AuthService } from "./auth.service";
import { RegisterDto } from "./dto/register.dto";
import type { Request, Response } from "express";
import { LoginDto } from "./dto/login.dto";
import { COOKIE_KEYS } from "@nexabase/constants";
import { JwtAuthGuard } from "./jwt-auth.guard";
import type { JwtPayload } from "@nexabase/types";
import { CurrentUser } from "./current-user.decorator";
import { ConfigService } from "@nestjs/config";

@Controller( 'auth' )
export class AuthController {
  constructor( private authService: AuthService, private configService: ConfigService ) {
  }

  @Post( 'register' )
  async register( @Body() dto: RegisterDto, @Res( { passthrough: true } ) res: Response ) {
    const tokens = await this.authService.register( dto )
    this.authService.setTokenCookies( res, tokens )
    return { message: 'User registered successfully' }
  }

  @Post( 'login' )
  @HttpCode( 200 )
  async login( @Body() dto: LoginDto, @Res( { passthrough: true } ) res: Response ) {
    const tokens =await this.authService.login( dto )
    this.authService.setTokenCookies( res,  tokens )
    return { message: 'User logged in successfully' }
  }

  @Post( 'logout' )
  @HttpCode( 200 )
  async logout( @Res( { passthrough: true } ) res: Response ) {
    this.authService.clearTokenCookies( res )
    return { message: 'User logged out successfully' }
  }

  @Post( 'refresh' )
  @HttpCode( 200 )
  async refresh( @Req() req: Request, @Res( { passthrough: true } ) res: Response ) {
    const refreshToken = req.cookies[ COOKIE_KEYS.REFRESH_TOKEN ] as string
    const tokens = await this.authService.refreshTokens( refreshToken )
    this.authService.setTokenCookies( res, tokens )
    return { message: 'Tokens Refreshed' }
  }

  @UseGuards( JwtAuthGuard )
  @Get( 'me' )
  me( @CurrentUser() user: JwtPayload ) {
    return user
  }


  // ==========================================
  // Google OAuth
  // ==========================================

  @Get('google')
  @Redirect()
  googleLogin(@Res({ passthrough: true }) res: Response) {
    const state = this.authService.generateOAuthState();

    res.cookie('google_oauth_state', state, {
      httpOnly: true,
      secure: this.configService.get('NODE_ENV') === 'production',
      sameSite: 'lax',
      maxAge: 5 * 60 * 1000,
      path: '/',
    });

    return {
      url: this.authService.getGoogleAuthUrl(state),
    };
  }

  @Get('google/callback')
  async googleCallback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const storedState = req.cookies?.google_oauth_state;

    res.clearCookie('google_oauth_state', {
      httpOnly: true,
      secure: this.configService.get('NODE_ENV') === 'production',
      sameSite: 'lax',
      path: '/',
    });

    if (
      !this.authService.verifyOAuthState(state, storedState)
    ) {
      throw new UnauthorizedException('Invalid OAuth state');
    }

    const tokens = await this.authService.handleGoogleCallback(code);

    this.authService.setTokenCookies(res, tokens);

    return res.redirect(
      `${this.configService.get<string>('WEB_URL')}/dashboard`,
    );
  }

  // ==========================================
  // GitHub OAuth
  // ==========================================

  @Get('github')
  @Redirect()
  githubLogin(@Res({ passthrough: true }) res: Response) {
    const state = this.authService.generateOAuthState();

    res.cookie('github_oauth_state', state, {
      httpOnly: true,
      secure: this.configService.get('NODE_ENV') === 'production',
      sameSite: 'lax',
      maxAge: 5 * 60 * 1000,
      path: '/',
    });

    return {
      url: this.authService.getGithubAuthUrl(state),
    };
  }

  @Get('github/callback')
  async githubCallback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const storedState = req.cookies?.github_oauth_state;

    res.clearCookie('github_oauth_state', {
      httpOnly: true,
      secure: this.configService.get('NODE_ENV') === 'production',
      sameSite: 'lax',
      path: '/',
    });

    if (
      !this.authService.verifyOAuthState(state, storedState)
    ) {
      throw new UnauthorizedException('Invalid OAuth state');
    }

    const tokens = await this.authService.handleGithubCallback(code);

    this.authService.setTokenCookies(res, tokens);

    return res.redirect(
      `${this.configService.get<string>('WEB_URL')}/dashboard`,
    );
  }

}
