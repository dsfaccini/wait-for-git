export interface QuietHoursSpec {
  readonly startMinutes: number;
  readonly endMinutes: number;
  readonly timezone: string;
  readonly raw: string;
}

export type ParseQuietHoursResult =
  | { readonly ok: true; readonly spec: QuietHoursSpec }
  | { readonly ok: false; readonly error: string };

const QUIET_HOURS_REGEX = /^(\d{2}):(\d{2})-(\d{2}):(\d{2})\s+(\S+)$/;
const MINUTE_MS = 60 * 1000;
const MINUTES_PER_DAY = 24 * 60;
const DST_GUARD_MINUTES = 120;
const MAX_LOOKAHEAD_MS = 50 * 60 * MINUTE_MS;
const MAX_FORMATTER_CACHE_SIZE = 512;

const formatterCache = new Map<string, Intl.DateTimeFormat>();

function cacheFormatter(key: string, formatter: Intl.DateTimeFormat): void {
  if (formatterCache.has(key)) {
    return;
  }
  if (formatterCache.size >= MAX_FORMATTER_CACHE_SIZE) {
    const oldestKey = formatterCache.keys().next().value;
    if (oldestKey !== undefined) {
      formatterCache.delete(oldestKey);
    }
  }
  formatterCache.set(key, formatter);
}

function getFormatter(timezone: string): Intl.DateTimeFormat {
  const lookupKey = timezone.toLowerCase();
  const cached = formatterCache.get(lookupKey);
  if (cached) {
    return cached;
  }
  const formatter = new Intl.DateTimeFormat("en-US", {
    timeZone: timezone,
    hourCycle: "h23",
    hour: "2-digit",
    minute: "2-digit",
  });
  const canonicalKey = formatter.resolvedOptions().timeZone.toLowerCase();
  const existingCanonical = formatterCache.get(canonicalKey);
  if (existingCanonical) {
    cacheFormatter(lookupKey, existingCanonical);
    return existingCanonical;
  }
  cacheFormatter(canonicalKey, formatter);
  cacheFormatter(lookupKey, formatter);
  return formatter;
}

function getLocalMinutesOfDay(ms: number, timezone: string): number {
  const parts = getFormatter(timezone).formatToParts(new Date(ms));
  let hour = 0;
  let minute = 0;
  for (const part of parts) {
    if (part.type === "hour") {
      hour = Number(part.value);
    } else if (part.type === "minute") {
      minute = Number(part.value);
    }
  }
  return (hour % 24) * 60 + minute;
}

export function parseQuietHours(input: string): ParseQuietHoursResult {
  const trimmed = input.trim();
  const match = QUIET_HOURS_REGEX.exec(trimmed);
  if (!match || !match[1] || !match[2] || !match[3] || !match[4] || !match[5]) {
    return {
      ok: false,
      error: "Expected format 'HH:MM-HH:MM IANA/Timezone'",
    };
  }

  const startHour = Number(match[1]);
  const startMin = Number(match[2]);
  const endHour = Number(match[3]);
  const endMin = Number(match[4]);
  const timezone = match[5];

  if (startHour > 23 || startMin > 59 || endHour > 23 || endMin > 59) {
    return {
      ok: false,
      error: "Quiet Hours clock values must fall within 00:00..23:59",
    };
  }

  const startMinutes = startHour * 60 + startMin;
  const endMinutes = endHour * 60 + endMin;
  if (startMinutes === endMinutes) {
    return {
      ok: false,
      error: "Quiet Hours start and end times must differ",
    };
  }

  let canonicalTimezone: string;
  try {
    canonicalTimezone = getFormatter(timezone).resolvedOptions().timeZone;
  } catch {
    return {
      ok: false,
      error: `Invalid IANA timezone: ${timezone}`,
    };
  }

  return {
    ok: true,
    spec: {
      startMinutes,
      endMinutes,
      timezone: canonicalTimezone,
      raw: trimmed,
    },
  };
}

export function isWithinQuietHours(spec: QuietHoursSpec, nowMs: number): boolean {
  const minuteOfDay = getLocalMinutesOfDay(nowMs, spec.timezone);
  if (spec.startMinutes < spec.endMinutes) {
    return minuteOfDay >= spec.startMinutes && minuteOfDay < spec.endMinutes;
  }
  return minuteOfDay >= spec.startMinutes || minuteOfDay < spec.endMinutes;
}

export function nextQuietHoursTransition(spec: QuietHoursSpec, nowMs: number): number {
  const baseMinuteMs = Math.floor(nowMs / MINUTE_MS) * MINUTE_MS;
  const initialState = isWithinQuietHours(spec, baseMinuteMs);
  const limitMs = baseMinuteMs + MAX_LOOKAHEAD_MS;
  const targetMinutes = initialState ? spec.endMinutes : spec.startMinutes;

  const currentLocal = getLocalMinutesOfDay(baseMinuteMs, spec.timezone);
  let deltaMinutes = (targetMinutes - currentLocal + MINUTES_PER_DAY) % MINUTES_PER_DAY;
  if (deltaMinutes === 0) {
    deltaMinutes = MINUTES_PER_DAY;
  }

  const initialJumpMinutes = Math.max(1, deltaMinutes - DST_GUARD_MINUTES);
  let probeMs = baseMinuteMs + initialJumpMinutes * MINUTE_MS;
  if (probeMs <= limitMs && isWithinQuietHours(spec, probeMs) !== initialState) {
    // Verify the earliest minute inside the jump bracket (guards against extreme DST shifts).
    let low = baseMinuteMs + MINUTE_MS;
    let high = probeMs;
    while (low < high) {
      const mid = Math.floor((low + high) / (2 * MINUTE_MS)) * MINUTE_MS;
      if (isWithinQuietHours(spec, mid) !== initialState) {
        high = mid;
      } else {
        low = mid + MINUTE_MS;
      }
    }
    return low;
  }

  while (probeMs <= limitMs) {
    if (isWithinQuietHours(spec, probeMs) !== initialState) {
      return probeMs;
    }
    probeMs += MINUTE_MS;
  }

  throw new Error(`No Quiet Hours transition found within 50 hours for ${spec.raw}`);
}

export function nextActiveAt(spec: QuietHoursSpec, nowMs: number): number {
  if (!isWithinQuietHours(spec, nowMs)) {
    return nowMs;
  }
  return nextQuietHoursTransition(spec, nowMs);
}
