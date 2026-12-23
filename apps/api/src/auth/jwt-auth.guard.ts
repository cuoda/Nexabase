import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { COOKIE_KEYS } from '@nexabase/constants';
import type { JwtPayload } from '@nexabase/types';
import type { Request } from 'express';

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(
    private jwtService: JwtService,
    private coonfigService: ConfigService,
  ) {
  }

  canActivate( context: ExecutionContext ): boolean {
    const request = context.switchToHttp().getRequest<Request>()

    const token = request.cookies?.[ COOKIE_KEYS.ACCESS_TOKEN ] as string | undefined;
    if ( ! token ) {
      throw new UnauthorizedException( 'Not authenticated' )
    }
    try {
      const payload = this.jwtService.verify<JwtPayload>( token, {
        secret: this.coonfigService.get<string>( 'JWT_ACCESS_SECRET' ),
      } )
      request[ 'user' ] = payload;
      return true;
    } catch ( error ) {
      throw new UnauthorizedException( 'Invalid token' )
    }
  }
}
