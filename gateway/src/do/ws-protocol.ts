import { VerdictOutputSchema, WaitTargetSchema, WfgEventSchema } from "@wfg/protocol";
import { z } from "zod";
import { PLATFORM_LIMITS } from "../policies/platform-limits.js";
import { DigestBatchSchema, DigestWindowSchema } from "./digest-coalescer.js";

export const WS_CLOSE_ROTATE = 4001;
export const WS_MAX_AGE_MS = 60 * 60 * 1000;
export const WS_ROTATE_HINT_MS = 50 * 60 * 1000;
export const DEFAULT_MAX_INTERESTS_PER_SOCKET = PLATFORM_LIMITS.maxInterestsPerSocket;
export const MAX_CLIENT_FRAME_BYTES = 32 * 1024;

export const InterestModeSchema = z.enum(["digest", "realtime"]);
export type InterestMode = z.infer<typeof InterestModeSchema>;

export const InterestSchema = z.object({
  id: z.string().min(1).max(128),
  repo: z
    .string()
    .min(1)
    .max(200)
    .regex(/^[a-z0-9_.-]+\/[a-z0-9_.-]+$/i),
  prNumbers: z.array(z.number().int().positive()).max(64).optional(),
  runIds: z.array(z.number().int().positive()).max(64).optional(),
  events: z.array(z.string().min(1).max(64)).max(64).optional(),
  since: z.string().max(32).regex(/^seq_\d+$/).optional(),
  mode: InterestModeSchema.default("digest"),
  window: DigestWindowSchema.default("5m"),
  quietHours: z.string().min(1).max(64).optional(),
  urgentOn: z.array(z.string().min(1).max(64)).max(16).default([]),
  urgentBypassQuietHours: z.boolean().default(true),
  ignoreSelf: z.string().min(1).max(64).optional(),
  ignoreBots: z.boolean().default(false),
  ignoreBotPatterns: z.array(z.string().min(1).max(64)).max(16).default([]),
  maxWakesPerHour: z.number().int().positive().max(3600).default(12),
  waitTarget: WaitTargetSchema.optional(),
});
export type Interest = z.infer<typeof InterestSchema>;

export const ClientFrameSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("interest.sync"),
    interests: z.array(InterestSchema).max(DEFAULT_MAX_INTERESTS_PER_SOCKET),
  }),
  z.object({
    type: z.literal("interest.add"),
    interests: z.array(InterestSchema).max(DEFAULT_MAX_INTERESTS_PER_SOCKET),
  }),
  z.object({
    type: z.literal("interest.remove"),
    interestIds: z.array(z.string().min(1).max(128)).max(DEFAULT_MAX_INTERESTS_PER_SOCKET),
  }),
  z.object({
    type: z.literal("heartbeat"),
    clientTimeMs: z.number().int().nonnegative(),
  }),
]);
export type ClientFrame = z.infer<typeof ClientFrameSchema>;

export const ServerFrameSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("armed"),
    socketId: z.string().min(1).max(128),
    interestIds: z.array(z.string()),
    latestCursor: z.string().regex(/^seq_\d+$/),
    rotateAfterMs: z.number().int().positive(),
    maxAgeMs: z.number().int().positive(),
    gapDetected: z.boolean(),
  }),
  z.object({
    type: z.literal("event"),
    cursor: z.string().regex(/^seq_\d+$/),
    interestId: z.string().min(1),
    event: WfgEventSchema,
    suppressedCount: z.number().int().nonnegative().optional(),
  }),
  z.object({
    type: z.literal("verdict"),
    cursor: z.string().regex(/^seq_\d+$/),
    interestId: z.string().min(1),
    verdict: VerdictOutputSchema,
  }),
  z.object({
    type: z.literal("digest"),
    cursor: z.string().regex(/^seq_\d+$/),
    interestId: z.string().min(1),
    digest: DigestBatchSchema,
  }),
  z.object({
    type: z.literal("heartbeatAck"),
    serverTimeMs: z.number().int().nonnegative(),
  }),
  z.object({
    type: z.literal("rotate"),
    reason: z.string().optional(),
    closeCode: z.number().int().optional(),
  }),
  z.object({
    type: z.literal("error"),
    code: z.string().min(1),
    message: z.string().min(1),
    interestId: z.string().optional(),
  }),
]);
export type ServerFrame = z.infer<typeof ServerFrameSchema>;

export const SocketAttachmentSchema = z.object({
  socketId: z.string().min(1).max(128),
  principalId: z.string().min(1).max(128),
  connectedAtMs: z.number().int().nonnegative(),
  rotateAtMs: z.number().int().nonnegative(),
  maxAgeAtMs: z.number().int().nonnegative(),
  lastCursor: z.string().regex(/^seq_\d+$/),
  keyId: z.string().min(1).max(128).optional(),
  ownerLogin: z.string().trim().min(1).max(100).optional(),
  allowedRepos: z.array(z.string().min(1).max(200)).optional(),
  allowedInstallations: z.array(z.number().int().positive()).optional(),
  rateWindowStartMs: z.number().int().nonnegative().optional(),
  framesInWindow: z.number().int().nonnegative().optional(),
  syncsInWindow: z.number().int().nonnegative().optional(),
});
export type SocketAttachment = z.infer<typeof SocketAttachmentSchema>;

export function serializeSocketAttachment(attachment: SocketAttachment): SocketAttachment {
  return SocketAttachmentSchema.parse(attachment);
}

export function parseSocketAttachment(raw: unknown): SocketAttachment | null {
  const result = SocketAttachmentSchema.safeParse(raw);
  return result.success ? result.data : null;
}
