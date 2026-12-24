'use client'

import { useActionState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { zodResolver } from '@hookform/resolvers/zod';
import { z } from 'zod';
import Link from 'next/link';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import {
  Field,
  FieldError,
  FieldGroup,
  FieldLabel,
} from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { authAction } from '@/features/auth/action';
import { AUTH_INTENT } from '@/features/auth/constants';
import { loginSchema } from '@/features/auth/client.schema';

type loginFormValues = z.infer<typeof loginSchema>;

