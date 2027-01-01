import { z } from "zod";
import {
  SafeHttpUrlSchema,
  VerdictOutputSchema,
  VerdictSchema,
  containsSensitiveToken,
} from "./core.js";
import { WaitTargetSchema } from "./targets.js";

function noSensitiveToken(value: string): boolean {
  return !containsSensitiveToken(value);
}

const SafeLabelSchema = z
  .string()
  .trim()
  .min(1)
  .max(200)
  .refine(noSensitiveToken, {
    message: "Field must not contain credential tokens",
  });

const SafeIdSchema = z
  .string()
  .trim()
  .min(1)
  .max(128)
  .refine(noSensitiveToken, {
    message: "Identifier must not contain credential tokens",
  });

const RepoSlugSchema = z
  .string()
  .trim()
  .min(3)
  .max(200)
  .regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i, {
    message: "Repository must be in owner/repo format",
  });

export const DetachedWaitStatusSchema = z.enum([
  "active",
  "completed",
  "cancelled",
]);
export type DetachedWaitStatus = z.infer<typeof DetachedWaitStatusSchema>;

export const MAX_DETACHED_WAIT_TIMEOUT_SECONDS = 259_200;

export const CreateDetachedWaitRequestSchema = z
  .object({
    repo: RepoSlugSchema,
    target: WaitTargetSchema,
    timeoutSeconds: z
      .number()
      .int()
      .min(1)
      .max(MAX_DETACHED_WAIT_TIMEOUT_SECONDS),
    clientIntentId: SafeIdSchema.optional(),
    label: SafeLabelSchema.optional(),
    destinationId: SafeIdSchema.optional(),
  })
  .strict();
export type CreateDetachedWaitRequest = z.infer<
  typeof CreateDetachedWaitRequestSchema
>;

export const DetachedWaitRecordSchema = z
  .object({
    waitId: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    keyId: z.string().min(1).max(128),
    repo: z.string().min(3).max(200),
    target: WaitTargetSchema,
    status: DetachedWaitStatusSchema,
    clientIntentId: z.string().min(1).max(128).optional(),
    label: z.string().min(1).max(200).optional(),
    destinationId: z.string().min(1).max(128).optional(),
    createdAtMs: z.number().int().nonnegative(),
    timeoutAtMs: z.number().int().nonnegative(),
    completedAtMs: z.number().int().nonnegative().optional(),
    inboxId: z.string().min(1).max(128).optional(),
  })
  .strict();
export type DetachedWaitRecord = z.infer<typeof DetachedWaitRecordSchema>;

export const WakeupDeliveryStatusSchema = z.enum([
  "none",
  "pending",
  "delivered",
  "quarantined",
]);
export type WakeupDeliveryStatus = z.infer<typeof WakeupDeliveryStatusSchema>;

export const InboxItemRecordSchema = z
  .object({
    inboxId: z.string().min(1).max(128),
    waitId: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    keyId: z.string().min(1).max(128),
    repo: z.string().min(3).max(200),
    clientIntentId: z.string().min(1).max(128).optional(),
    label: z.string().min(1).max(200).optional(),
    verdict: VerdictOutputSchema,
    createdAtMs: z.number().int().nonnegative(),
    expiresAtMs: z.number().int().nonnegative(),
    leaseHolder: z.string().min(1).max(128).nullable(),
    leaseGeneration: z.number().int().nonnegative(),
    leaseExpiresAtMs: z.number().int().nonnegative().nullable(),
    ackedAtMs: z.number().int().nonnegative().nullable(),
    destinationId: z.string().min(1).max(128).nullable(),
    deliveryStatus: WakeupDeliveryStatusSchema,
    deliveryAttempts: z.number().int().nonnegative(),
    nextDeliveryAtMs: z.number().int().nonnegative().nullable(),
  })
  .strict();
export type InboxItemRecord = z.infer<typeof InboxItemRecordSchema>;

export const InboxClaimRequestSchema = z
  .object({
    action: z.literal("claim"),
    repo: RepoSlugSchema,
    consumerId: SafeIdSchema,
    leaseSeconds: z.number().int().min(15).max(600).default(60),
    maxItems: z.number().int().min(1).max(20).default(1),
    waitId: SafeIdSchema.optional(),
  })
  .strict();
export type InboxClaimRequest = z.infer<typeof InboxClaimRequestSchema>;

export const InboxAckRequestSchema = z
  .object({
    action: z.literal("ack"),
    repo: RepoSlugSchema,
    inboxId: SafeIdSchema,
    leaseGeneration: z.number().int().positive(),
  })
  .strict();
export type InboxAckRequest = z.infer<typeof InboxAckRequestSchema>;

export const InboxActionRequestSchema = z.discriminatedUnion("action", [
  InboxClaimRequestSchema,
  InboxAckRequestSchema,
]);
export type InboxActionRequest = z.infer<typeof InboxActionRequestSchema>;

export const WakeupDestinationStatusSchema = z.enum([
  "pending",
  "verified",
  "disabled",
]);
export type WakeupDestinationStatus = z.infer<
  typeof WakeupDestinationStatusSchema
>;

export const WakeupDestinationRecordSchema = z
  .object({
    destinationId: z.string().min(1).max(128),
    ownerUserId: z.number().int().positive(),
    url: SafeHttpUrlSchema,
    host: z.string().min(1).max(255),
    label: z.string().min(1).max(200),
    status: WakeupDestinationStatusSchema,
    createdAt: z.string().datetime(),
    verifiedAt: z.string().datetime().nullable(),
    disabledAt: z.string().datetime().nullable(),
  })
  .strict();
export type WakeupDestinationRecord = z.infer<
  typeof WakeupDestinationRecordSchema
>;

export const WakeupPayloadSchema = z
  .object({
    version: z.literal(1),
    inboxId: SafeIdSchema,
    waitId: SafeIdSchema,
    clientIntentId: SafeIdSchema.optional(),
    repo: RepoSlugSchema,
    verdict: VerdictSchema,
    exitCode: z.number().int().min(0).max(6),
    headSha: z
      .string()
      .min(1)
      .max(128)
      .refine(noSensitiveToken, {
        message: "headSha must not contain credential tokens",
      })
      .optional(),
    cursor: z
      .string()
      .min(1)
      .max(128)
      .refine(noSensitiveToken, {
        message: "cursor must not contain credential tokens",
      }),
    reason: z
      .string()
      .min(1)
      .max(256)
      .refine(noSensitiveToken, {
        message: "reason must not contain credential tokens",
      }),
    decidedBy: z
      .array(
        z
          .string()
          .min(1)
          .max(64)
          .refine(noSensitiveToken, {
            message: "decidedBy entry must not contain credential tokens",
          }),
      )
      .max(32)
      .optional(),
    observedAt: z.string().datetime(),
  })
  .strict();
export type WakeupPayload = z.infer<typeof WakeupPayloadSchema>;
