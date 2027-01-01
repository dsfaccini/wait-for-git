export interface GatewayRoute {
  readonly path: string;
  readonly methods: readonly ("GET" | "POST" | "DELETE" | "OPTIONS")[];
  readonly allowForeignWorkers: boolean;
  readonly allowCors?: boolean;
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
  { path: "/v1/auth/github/start", methods: ["GET"], allowForeignWorkers: false },
  { path: "/v1/auth/github/callback", methods: ["GET"], allowForeignWorkers: true },
  {
    path: "/v1/auth/exchange",
    methods: ["POST", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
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
    methods: ["GET", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
  },
  {
    path: "/v1/keys",
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/relay/verify",
    methods: ["POST", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/waits",
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/inbox",
    methods: ["GET", "POST", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
  {
    path: "/v1/destinations",
    methods: ["GET", "POST", "DELETE", "OPTIONS"],
    allowForeignWorkers: false,
    allowCors: true,
    requiresMachineKey: true,
    requiresJsonPostBody: true,
  },
];
