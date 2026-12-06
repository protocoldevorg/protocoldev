import { createPoppyApp } from "./app";
import type { AppBindings } from "./helpers";
export { PoppyStoreDO } from "./durable-store";

const app = createPoppyApp();

export default {
  async fetch(
    request: Request,
    env: AppBindings,
    ctx: ExecutionContext,
  ): Promise<Response> {
    return app.fetch(request, env, ctx);
  },
};
