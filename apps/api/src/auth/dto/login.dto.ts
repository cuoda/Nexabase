import { LoginInput } from '@nexabase/types';
import { IsEmail, IsString } from 'class-validator';

export class LoginDto implements LoginInput {
  @IsEmail()
  email!: string;

  @IsString()
  password!: string;
}
