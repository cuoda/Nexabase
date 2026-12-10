import { Injectable, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { drizzle, type NeonHttpDatabase } from 'drizzle-orm/neon-http';
import { relations } from './schema/relations';

export type DrizzleDB = NeonHttpDatabase<typeof relations>;

@Injectable()
export class DrizzleService implements OnModuleInit {
  public db!: DrizzleDB;

  constructor(private readonly configService: ConfigService) {}

  onModuleInit(): void {
    const databaseUrl = this.configService.getOrThrow<string>('DATABASE_URL');

    this.db = drizzle(databaseUrl, { relations });
  }
}
