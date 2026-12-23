import { z } from "zod";

export const createProjectSchema = z.object({
  name: z.string().min(1).max(200),
  scope: z.string().max(2000).optional(),
  description: z.string().max(5000).optional(),
});

export const createEvidenceSchema = z.object({
  projectId: z.string().uuid().optional(),
  kind: z.string().min(1).max(100),
  title: z.string().min(1).max(300),
  content: z.string().optional(),
  sourceUrl: z.string().url().optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

export const validateEvidenceSchema = z.object({
  status: z.enum(["validated", "rejected", "stale"]),
  note: z.string().max(2000).optional(),
});

export const createAuthorizationSchema = z.object({
  projectId: z.string().uuid().optional(),
  scope: z.string().min(1).max(5000),
  grantedBy: z.string().max(200).optional(),
  grantedAt: z.string().datetime().optional(),
  expiresAt: z.string().datetime().optional(),
  notes: z.string().max(2000).optional(),
});
