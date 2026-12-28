export interface GatewayRoute {
  readonly path: string;
  readonly methods: readonly ("GET" | "POST" | "DELETE")[];
  readonly allowForeignWorkers: boolean;
  readonly requiresMachineKey?: boolean;
  readonly requiresWebSocketUpgrade?: boolean;
  readonly requiresWebhookHeaders?: boolean;
  readonly requiresJsonPostBody?: boolean;
}

export const GATEWAY_ROUTES: readonly GatewayRoute[] = [
  { path: "/healthz", methods: ["GET"], allowForeignWorkers: false },
  {
    path: "/webhooks/github",
    methods: ["POST"],
    allowForeignWorkers: true,
    requiresWebhookHeaders: true,
  },
  { path: "/v1/auth/github/callback", methods: ["GET"], allowForeignWorkers: true },
  {
    path: "/v1/auth/exchange",
    methods: ["POST"],
    allowForeignWorkers: false,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/connect",
    methods: ["GET"],
    allowForeignWorkers: false,
    requiresMachineKey: true,
    requiresWebSocketUpgrade: true,
  },
  {
    path: "/v1/state",
    methods: ["GET"],
    allowForeignWorkers: false,
    requiresMachineKey: true,
  },
  {
    path: "/v1/keys",
    methods: ["GET", "POST", "DELETE"],
    allowForeignWorkers: false,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/relay/verify",
    methods: ["POST"],
    allowForeignWorkers: false,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
];
