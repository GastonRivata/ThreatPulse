import { viewFeed } from "@/app/feeds/handler";

export const dynamic = "force-dynamic";

export async function GET(request: Request, ctx: { params: Promise<{ token: string; file: string }> }) {
  const { token, file } = await ctx.params;
  return viewFeed(request, token, file);
}
