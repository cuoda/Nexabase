import { Body, Controller, Get, HttpCode, Post, Query, Redirect, Req, Res, UseGuards } from "@nestjs/common";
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
    const tokens = this.authService.login( dto )
    this.authService.setTokenCookies( res, await tokens )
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

  @Get('google')
  @Redirect()
  googleLogin(){
    return {url: this.authService.getGoogleAuthUrl()}
  }

  @Get('google/callback')
  async googleCallback(@Query('code') code:string, @Res() res:Response){
    const tokens = await this.authService.handleGoogleCallback(code)
    this.authService.setTokenCookies(res, tokens)
    return res.redirect(`${this.configService.get<string>("WEB_URL")}/dashboard`)
  }

  @Get('github')
  @Redirect()
  githubLogin(){
    return {url: this.authService.getGithubAuthUrl()}
  }

  @Get('github/callback')
  async githubCallback(@Query('code') code:string, @Res() res:Response){
    const tokens = await this.authService.handleGithubCallback(code)
    this.authService.setTokenCookies(res, tokens)
    return res.redirect(`${this.configService.get<string>("WEB_URL")}/dashboard`)
  }
}
