import { describe, expect, it } from "vitest";
import {
  MAX_GITHUB_REST_TIMEOUT_MS,
  createGitHubRestAuthClient,
} from "./github-rest.js";
import { handleAuthExchange } from "./device-flow.js";
import { InMemoryMachineKeyStore } from "./machine-keys.js";

describe("createGitHubRestAuthClient", () => {
  it("validates apiBaseUrl, allowLoopbackHttp, timeoutMs, and token format", async () => {
    const seenUrls: string[] = [];
    const seenHeaders: Headers[] = [];
    const seenRedirects: (RequestRedirect | undefined)[] = [];

    const client = createGitHubRestAuthClient({
      apiBaseUrl: "https://github.example.com/api/v3/",
      fetchImpl: async (input, init) => {
        seenUrls.push(String(input));
        seenHeaders.push(new Headers(init?.headers));
        seenRedirects.push(init?.redirect);
        return Response.json({ id: 7, login: "octocat" });
      },
    });

    const user = await client.getAuthenticatedUser("ghu_valid_ascii_token_123");
    expect(user).toEqual({ id: 7, login: "octocat" });
    expect(seenUrls).toEqual(["https://github.example.com/api/v3/user"]);
    expect(seenHeaders[0]?.get("Authorization")).toBe("Bearer ghu_valid_ascii_token_123");
    expect(seenHeaders[0]?.get("Accept")).toBe("application/vnd.github+json");
    expect(seenHeaders[0]?.get("X-GitHub-Api-Version")).toBe("2022-11-28");
    expect(seenHeaders[0]?.get("User-Agent")).toBe("wait-for-git");
    expect(seenRedirects[0]).toBe("manual");

    for (const badUrl of [
      "not-a-url",
      "http://api.github.com",
      "https://user:pass@api.github.com",
      "https://api.github.com?foo=1",
      "https://api.github.com#frag",
      "https://10.0.0.1",
      "https://169.254.169.254",
      "https://192.168.1.10",
      "https://github.internal",
      "http://127.0.0.1:8080",
      "https://localhost:8443",
      "http://[::1]:8080",
    ]) {
      expect(() => createGitHubRestAuthClient({ apiBaseUrl: badUrl })).toThrow();
    }

    for (const loopbackUrl of [
      "http://127.0.0.1:8080",
      "https://127.0.0.1:8443",
      "http://localhost:8080",
      "https://localhost:8443",
      "http://[::1]:8080",
      "https://[::1]:8443",
    ]) {
      expect(() =>
        createGitHubRestAuthClient({
          apiBaseUrl: loopbackUrl,
          allowLoopbackHttp: true,
        }),
      ).not.toThrow();
    }

    for (const badTimeout of [
      0,
      -1,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      MAX_GITHUB_REST_TIMEOUT_MS + 1,
    ]) {
      expect(() => createGitHubRestAuthClient({ timeoutMs: badTimeout })).toThrow();
    }

    const noCallClient = createGitHubRestAuthClient({
      fetchImpl: async () => {
        throw new Error("fetch should not be called");
      },
    });
    for (const badToken of ["", "ghu_has space", "ghu_line\nbreak", "ghu_cr\r", "ghu_nonascii_é"]) {
      await expect(noCallClient.getAuthenticatedUser(badToken)).rejects.toThrow();
    }
    await expect(noCallClient.listInstallationRepositories("ghu_valid_token", 0)).rejects.toThrow();
    await expect(noCallClient.listInstallationRepositories("ghu_valid_token", -5)).rejects.toThrow();
    await expect(noCallClient.listInstallationRepositories("ghu_valid_token", 1.5)).rejects.toThrow();
  });

  it("never leaks token in HTTP, JSON, or validation errors", async () => {
    const secretToken = "ghu_super_secret_token_never_leak";
    const statusClient = createGitHubRestAuthClient({
      fetchImpl: async () => new Response(secretToken, { status: 401 }),
    });
    await expect(statusClient.getAuthenticatedUser(secretToken)).rejects.toThrow("status 401");
    await expect(statusClient.getAuthenticatedUser(secretToken)).rejects.not.toThrow(secretToken);

    const invalidJsonClient = createGitHubRestAuthClient({
      fetchImpl: async () => new Response(`bad-json-${secretToken}`, { status: 200 }),
    });
    await expect(invalidJsonClient.getAuthenticatedUser(secretToken)).rejects.not.toThrow(
      secretToken,
    );

    const badSchemaClient = createGitHubRestAuthClient({
      fetchImpl: async () => Response.json({ wrong: secretToken }),
    });
    await expect(badSchemaClient.listUserInstallations(secretToken)).rejects.not.toThrow(
      secretToken,
    );
  });

  it("paginates installations and repositories across pages and surfaces >1000 truncation", async () => {
    const pagesRequested: string[] = [];
    const client = createGitHubRestAuthClient({
      fetchImpl: async (input) => {
        const url = new URL(String(input));
        pagesRequested.push(`${url.pathname}${url.search}`);
        const page = Number(url.searchParams.get("page") ?? "1");
        if (url.pathname === "/user") {
          return Response.json({ id: 42, login: "octocat" });
        }
        if (url.pathname === "/user/installations") {
          const count = page === 1 ? 100 : 12;
          const installations = Array.from({ length: count }, (_, idx) => ({
            id: (page - 1) * 100 + idx + 1,
            account: { login: "acme" },
          }));
          return Response.json({ total_count: 112, installations });
        }
        if (url.pathname === "/user/installations/1/repositories") {
          const count = page <= 2 ? 100 : 45;
          const repositories = Array.from({ length: count }, (_, idx) => ({
            id: (page - 1) * 100 + idx + 1,
            full_name: `acme/repo-${String((page - 1) * 100 + idx + 1)}`,
          }));
          return Response.json({ total_count: 245, repositories });
        }
        return new Response("not found", { status: 404 });
      },
    });

    const installs = await client.listUserInstallations("ghu_valid_token_123");
    expect(installs).toHaveProperty("total_count", 112);
    if (typeof installs === "object" && installs !== null && "installations" in installs && Array.isArray(installs.installations)) {
      expect(installs.installations.length).toBe(112);
    } else {
      throw new Error("Expected installations array");
    }

    const repos = await client.listInstallationRepositories("ghu_valid_token_123", 1);
    expect(repos).toHaveProperty("total_count", 245);
    if (typeof repos === "object" && repos !== null && "repositories" in repos && Array.isArray(repos.repositories)) {
      expect(repos.repositories.length).toBe(245);
    } else {
      throw new Error("Expected repositories array");
    }

    expect(pagesRequested).toEqual([
      "/user/installations?per_page=100&page=1",
      "/user/installations?per_page=100&page=2",
      "/user/installations/1/repositories?per_page=100&page=1",
      "/user/installations/1/repositories?per_page=100&page=2",
      "/user/installations/1/repositories?per_page=100&page=3",
    ]);

    const truncatedClient = createGitHubRestAuthClient({
      fetchImpl: async (input) => {
        const url = new URL(String(input));
        const page = Number(url.searchParams.get("page") ?? "1");
        if (url.pathname === "/user") {
          return Response.json({ id: 42, login: "octocat" });
        }
        if (url.pathname === "/user/installations") {
          return Response.json({ total_count: 1, installations: [{ id: 101 }] });
        }
        if (url.pathname === "/user/installations/101/repositories") {
          const repositories = Array.from({ length: 100 }, (_, idx) => ({
            id: (page - 1) * 100 + idx + 1,
            full_name: `acme/r-${String((page - 1) * 100 + idx + 1)}`,
          }));
          return Response.json({ total_count: 1050, repositories });
        }
        return new Response("not found", { status: 404 });
      },
    });

    const exchangeRes = await handleAuthExchange(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_token_123" }),
      }),
      {
        github: truncatedClient,
        store: new InMemoryMachineKeyStore(),
      },
    );
    expect(exchangeRes.status).toBe(502);
    expect(await exchangeRes.json()).toEqual({ error: "scope_list_truncated" });
  });

  it("cancels error bodies, tracks growing total_count, and fails closed on default 3-page truncation", async () => {
    let canceled = false;
    const errorStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("boom"));
      },
      cancel() {
        canceled = true;
      },
    });
    const cancelClient = createGitHubRestAuthClient({
      fetchImpl: async () => new Response(errorStream, { status: 500 }),
    });
    await expect(cancelClient.getAuthenticatedUser("ghu_valid_token_123")).rejects.toThrow(
      "status 500",
    );
    expect(canceled).toBe(true);

    // Growing total_count across pages updates instead of freezing on page 1.
    const growingClient = createGitHubRestAuthClient({
      fetchImpl: async (input) => {
        const page = Number(new URL(String(input)).searchParams.get("page") ?? "1");
        if (page === 1) {
          return new Response(
            JSON.stringify({
              total_count: 100,
              repositories: Array.from({ length: 100 }, (_, i) => ({
                id: i + 1,
                full_name: `acme/g-${String(i + 1)}`,
              })),
            }),
            {
              status: 200,
              headers: {
                "Content-Type": "application/json",
                Link: '<https://api.github.com/user/installations/1/repositories?page=2>; rel="next"',
              },
            },
          );
        }
        return Response.json({
          total_count: 105,
          repositories: Array.from({ length: 5 }, (_, i) => ({
            id: 101 + i,
            full_name: `acme/g-${String(101 + i)}`,
          })),
        });
      },
    });
    const grown = await growingClient.listInstallationRepositories("ghu_valid_token_123", 1);
    expect(grown).toHaveProperty("total_count", 105);

    // Missing total_count across 3 full pages triggers scope_list_truncated.
    let noTotalPages = 0;
    const noTotalClient = createGitHubRestAuthClient({
      fetchImpl: async (input) => {
        const url = new URL(String(input));
        const page = Number(url.searchParams.get("page") ?? "1");
        if (url.pathname === "/user") {
          return Response.json({ id: 42, login: "octocat" });
        }
        if (url.pathname === "/user/installations") {
          return Response.json({ installations: [{ id: 101 }] });
        }
        noTotalPages += 1;
        return Response.json({
          repositories: Array.from({ length: 100 }, (_, i) => ({
            id: (page - 1) * 100 + i + 1,
            full_name: `acme/nt-${String((page - 1) * 100 + i + 1)}`,
          })),
        });
      },
    });
    const noTotalRes = await handleAuthExchange(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_token_123" }),
      }),
      { github: noTotalClient, store: new InMemoryMachineKeyStore() },
    );
    expect(noTotalRes.status).toBe(502);
    expect(await noTotalRes.json()).toEqual({ error: "scope_list_truncated" });
    expect(noTotalPages).toBe(3);

    // Link: rel="next" on page 3 triggers scope_list_truncated even with short page.
    const linkNextClient = createGitHubRestAuthClient({
      fetchImpl: async (input) => {
        const url = new URL(String(input));
        const page = Number(url.searchParams.get("page") ?? "1");
        if (url.pathname === "/user") {
          return Response.json({ id: 42, login: "octocat" });
        }
        if (url.pathname === "/user/installations") {
          return Response.json({ installations: [{ id: 101 }] });
        }
        return new Response(
          JSON.stringify({
            repositories: Array.from({ length: page === 3 ? 1 : 100 }, (_, i) => ({
              id: (page - 1) * 100 + i + 1,
              full_name: `acme/ln-${String((page - 1) * 100 + i + 1)}`,
            })),
          }),
          {
            status: 200,
            headers: {
              "Content-Type": "application/json",
              Link: '<https://api.github.com/user/installations/101/repositories?page=4>; rel="next"',
            },
          },
        );
      },
    });
    const linkNextRes = await handleAuthExchange(
      new Request("https://api.waitforgit.dev/v1/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ githubAccessToken: "ghu_valid_token_123" }),
      }),
      { github: linkNextClient, store: new InMemoryMachineKeyStore() },
    );
    expect(linkNextRes.status).toBe(502);
    expect(await linkNextRes.json()).toEqual({ error: "scope_list_truncated" });
  });

  it("passes redirect: manual and rejects HTTP 302 and opaqueredirect while canceling body", async () => {
    const seenRedirects: (RequestRedirect | undefined)[] = [];
    let cancel302 = false;
    const stream302 = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("redirect-body"));
      },
      cancel() {
        cancel302 = true;
      },
    });
    const client302 = createGitHubRestAuthClient({
      fetchImpl: async (_input, init) => {
        seenRedirects.push(init?.redirect);
        return new Response(stream302, {
          status: 302,
          headers: { Location: "https://evil.example/steal" },
        });
      },
    });
    await expect(client302.getAuthenticatedUser("ghu_valid_token_123")).rejects.toThrow(
      "redirect response 302 rejected",
    );
    expect(seenRedirects[0]).toBe("manual");
    expect(cancel302).toBe(true);

    let cancelOpaque = false;
    const opaqueResponse = new Response(
      new ReadableStream<Uint8Array>({
        cancel() {
          cancelOpaque = true;
        },
      }),
      { status: 200 },
    );
    Object.defineProperty(opaqueResponse, "type", { value: "opaqueredirect" });
    Object.defineProperty(opaqueResponse, "status", { value: 0 });
    Object.defineProperty(opaqueResponse, "ok", { value: false });

    const clientOpaque = createGitHubRestAuthClient({
      fetchImpl: async (_input, init) => {
        seenRedirects.push(init?.redirect);
        return opaqueResponse;
      },
    });
    await expect(clientOpaque.getAuthenticatedUser("ghu_valid_token_123")).rejects.toThrow(
      "redirect response 0 rejected",
    );
    expect(seenRedirects[1]).toBe("manual");
    expect(cancelOpaque).toBe(true);
  });
});
