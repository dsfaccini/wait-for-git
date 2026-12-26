export interface GatewayRoute {
  readonly path: string;
  readonly methods: readonly ("GET" | "POST" | "DELETE")[];
  readonly allowForeignWorkers: boolean;
}

export const GATEWAY_ROUTES: readonly GatewayRoute[] = [
  { path: "/healthz", methods: ["GET"], allowForeignWorkers: false },
  { path: "/webhooks/github", methods: ["POST"], allowForeignWorkers: true },
  { path: "/v1/auth/github/callback", methods: ["GET"], allowForeignWorkers: true },
  { path: "/v1/auth/exchange", methods: ["POST"], allowForeignWorkers: false },
  { path: "/v1/connect", methods: ["GET"], allowForeignWorkers: false },
  { path: "/v1/state", methods: ["GET"], allowForeignWorkers: false },
  { path: "/v1/keys", methods: ["GET", "POST", "DELETE"], allowForeignWorkers: false },
  { path: "/v1/relay/verify", methods: ["POST"], allowForeignWorkers: false },
];
