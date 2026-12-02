// Minimal Node stand-in for the `cloudflare:workers` module so src/worker.ts can run under node --test.
export class DurableObject {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}
