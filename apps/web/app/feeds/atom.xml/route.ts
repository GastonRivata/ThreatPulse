import { publicFeed } from "@/app/feeds/handler";

export const dynamic = "force-dynamic";
export const GET = (request: Request) => publicFeed(request, "atom");
