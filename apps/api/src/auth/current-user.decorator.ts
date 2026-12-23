import { createParamDecorator, ExecutionContext } from "@nestjs/common";
import { JwtPayload } from "@nexabase/types";
import { Request } from "express";

export const CurrentUser = createParamDecorator(
  ( _data: unknown, ctx: ExecutionContext ): JwtPayload => {
    const request = ctx.switchToHttp().getRequest<Request>()
    return request[ 'user' ] as JwtPayload
  }
)