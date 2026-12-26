import { GATEWAY_ROUTES } from "./routes.js";

export interface RepoHubStub {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface RepoHubBinding {
  getByName(name: string): RepoHubStub;
}

export interface Env {
  readonly REPO_HUB: RepoHubBinding;
}

export class RepoHubDO implements DurableObject {
  private readonly ctx: DurableObjectState;

  public constructor(ctx: DurableObjectState, _env: Env) {
    this.ctx = ctx;
  }

  public async fetch(_request: Request): Promise<Response> {
    void this.ctx;
    return Response.json({ status: "ok", component: "RepoHubDO" });
  }
}

export default {
  async fetch(request: Request, _env: Env): Promise<Response> {
    const url = new URL(request.url);
    const route = GATEWAY_ROUTES.find((entry) => entry.path === url.pathname);
    if (!route) {
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    if (!route.methods.some((method) => method === request.method)) {
      return Response.json({ error: "method_not_allowed" }, { status: 405 });
    }
    if (url.pathname === "/healthz") {
      return Response.json({ status: "ok" });
    }
    return Response.json({ error: "not_implemented", path: url.pathname }, { status: 501 });
  },
};
