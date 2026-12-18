"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import { ManifestError, parseManifest } from "@threatpulse/core";
import {
  buildMessage, CHANNEL_KINDS, channelConfigSchemas, channelLabel, decryptJson, encryptJson, sendToChannel,
  type ChannelConfig, type ChannelKind,
} from "@threatpulse/db";
import { prisma } from "@/lib/db";
import { safeBackPath } from "@/lib/safe-path";
import { requireUser } from "@/lib/session";
import { siteUrl } from "@/lib/site";
import { canonicalQuery } from "@/lib/views";

const name = z.string().trim().min(1).max(80);
const uuid = z.string().uuid();

const done = (path: string, params: Record<string, string>): never => {
  revalidatePath(path);
  redirect(`${path}?${new URLSearchParams(params)}`);
};

async function emit(type: string, payload: Record<string, string>) {
  await prisma.platformEvent.create({ data: { type, payload: { ...payload, at: new Date().toISOString() } } });
}

// ---------- Vistas ----------

export async function saveView(formData: FormData) {
  const user = await requireUser();
  const parsed = z.object({ name, query: z.string().max(2000) }).safeParse({ name: formData.get("name"), query: formData.get("query") });
  if (!parsed.success) done("/mis/vistas", { error: "invalid" });
  const query = canonicalQuery(parsed.data!.query);
  await prisma.savedView.upsert({ where: { userId_name: { userId: user.id, name: parsed.data!.name } }, create: { userId: user.id, name: parsed.data!.name, query }, update: { query } });
  done("/mis/vistas", { ok: "view_saved" });
}

export async function deleteView(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) await prisma.savedView.deleteMany({ where: { id: id.data, userId: user.id } });
  done("/mis/vistas", { ok: "deleted" });
}

/** Genera un enlace de feed nuevo para la vista: el anterior deja de funcionar. */
export async function regenerateFeedToken(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) {
    await prisma.$executeRaw`UPDATE saved_view SET feed_token = replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')
      WHERE id = ${id.data}::uuid AND user_id = ${user.id}::uuid`;
  }
  done("/mis/vistas", { ok: "feed_regenerated" });
}

// ---------- Seguir ----------

export async function toggleFollow(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("threatId"));
  const back = safeBackPath(formData.get("back"));
  if (id.success) {
    const key = { userId_threatId: { userId: user.id, threatId: id.data } };
    const exists = await prisma.follow.findUnique({ where: key });
    if (exists) await prisma.follow.delete({ where: key });
    else if (await prisma.threat.findUnique({ where: { id: id.data }, select: { id: true } })) await prisma.follow.create({ data: { userId: user.id, threatId: id.data } });
  }
  revalidatePath(back);
  redirect(back);
}

// ---------- Watchlists ----------

const MAX_UPLOAD = 2 * 1024 * 1024;

export async function saveWatchlist(formData: FormData) {
  const user = await requireUser();
  const listName = name.safeParse(formData.get("name"));
  if (!listName.success) done("/mis/watchlists", { error: "name" });
  const file = formData.get("file");
  let filename = String(formData.get("format") ?? "");
  let text = String(formData.get("text") ?? "");
  if (file instanceof File && file.size > 0) {
    if (file.size > MAX_UPLOAD) done("/mis/watchlists", { error: "too_big" });
    filename = file.name;
    text = await file.text();
  }
  if (!text.trim()) done("/mis/watchlists", { error: "empty" });

  let parsed;
  try {
    parsed = parseManifest(filename, text);
  } catch (err) {
    done("/mis/watchlists", { error: err instanceof ManifestError ? "format" : "format" });
  }
  if (!parsed!.items.length) done("/mis/watchlists", { error: "no_items" });

  const list = await prisma.$transaction(async (tx) => {
    const wl = await tx.watchlist.upsert({
      where: { userId_name: { userId: user.id, name: listName.data! } },
      create: { userId: user.id, name: listName.data!, origin: parsed!.kind },
      update: { origin: parsed!.kind },
    });
    await tx.watchlistItem.deleteMany({ where: { watchlistId: wl.id } });
    await tx.watchlistItem.createMany({
      data: parsed!.items.map((i) => ({ watchlistId: wl.id, ecosystem: i.ecosystem, packageName: i.packageName.slice(0, 300), version: i.version?.slice(0, 100) ?? null, spec: i.spec?.slice(0, 100) ?? null })),
      skipDuplicates: true,
    });
    return wl;
  });
  // El worker revisa todas las amenazas contra la lista nueva y avisa por las reglas que la usan.
  await emit("watchlist.updated", { watchlistId: list.id });
  revalidatePath("/mis/watchlists");
  redirect(`/mis/watchlists/${list.id}?ok=saved&n=${parsed!.items.length}&skipped=${parsed!.skipped.length}`);
}

export async function deleteWatchlist(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) await prisma.watchlist.deleteMany({ where: { id: id.data, userId: user.id } });
  done("/mis/watchlists", { ok: "deleted" });
}

// ---------- Canales ----------

export async function createChannel(formData: FormData) {
  const user = await requireUser();
  const kind = z.enum(CHANNEL_KINDS).safeParse(formData.get("kind"));
  const channelName = name.safeParse(formData.get("name"));
  if (!kind.success || !channelName.success) done("/mis/alertas", { error: "channel" });
  const fields = Object.fromEntries([...formData.entries()].filter(([k, v]) => typeof v === "string" && ["to", "botToken", "chatId", "url", "secret"].includes(k) && v.trim() !== ""));
  const cfg = channelConfigSchemas[kind.data!].safeParse(fields);
  if (!cfg.success) done("/mis/alertas", { error: `channel_${kind.data}` });
  await prisma.alertChannel.create({
    data: { userId: user.id, name: channelName.data!, kind: kind.data!, configEnc: encryptJson(cfg.data), label: channelLabel(kind.data!, cfg.data as ChannelConfig) },
  });
  done("/mis/alertas", { ok: "channel_created" });
}

export async function deleteChannel(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) await prisma.alertChannel.deleteMany({ where: { id: id.data, userId: user.id } });
  done("/mis/alertas", { ok: "deleted" });
}

export async function testChannel(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  const channel = id.success ? await prisma.alertChannel.findFirst({ where: { id: id.data, userId: user.id } }) : null;
  if (!channel) done("/mis/alertas", { error: "channel" });
  const msg = buildMessage("Prueba", [{ title: "Mensaje de prueba de ThreatPulse", slug: "", ids: [], severity: "none", priorityBand: "P4", isKev: false, why: "Si lo ves, el canal funciona." }], siteUrl());
  try {
    await sendToChannel(channel!.kind as ChannelKind, decryptJson(channel!.configEnc), msg);
    await prisma.alertChannel.update({ where: { id: channel!.id }, data: { lastOkAt: new Date(), lastError: null } });
  } catch (err) {
    await prisma.alertChannel.update({ where: { id: channel!.id }, data: { lastError: (err as Error).message.slice(0, 500) } });
    done("/mis/alertas", { error: "test_failed" });
  }
  done("/mis/alertas", { ok: "test_sent" });
}

// ---------- Reglas ----------

export async function createRule(formData: FormData) {
  const user = await requireUser();
  const schema = z.object({
    name,
    filters: z.string().max(2000).default(""),
    watchlistId: uuid.or(z.literal("")).default(""),
    follows: z.boolean(),
    channels: z.array(uuid).min(1).max(10),
  });
  const parsed = schema.safeParse({
    name: formData.get("name"),
    filters: formData.get("filters") ?? "",
    watchlistId: formData.get("watchlistId") ?? "",
    follows: formData.get("follows") === "on",
    channels: formData.getAll("channels"),
  });
  if (!parsed.success) done("/mis/alertas", { error: "rule" });
  const d = parsed.data!;
  // Solo canales y watchlists propios.
  const [channels, watchlist] = await Promise.all([
    prisma.alertChannel.findMany({ where: { id: { in: d.channels }, userId: user.id }, select: { id: true } }),
    d.watchlistId ? prisma.watchlist.findFirst({ where: { id: d.watchlistId, userId: user.id }, select: { id: true } }) : null,
  ]);
  if (!channels.length || (d.watchlistId && !watchlist)) done("/mis/alertas", { error: "rule" });
  const rule = await prisma.alertRule.create({
    data: {
      userId: user.id, name: d.name, filters: canonicalQuery(d.filters), watchlistId: watchlist?.id ?? null, follows: d.follows,
      channels: { create: channels.map((c) => ({ channelId: c.id })) },
    },
  });
  await emit("rule.created", { ruleId: rule.id });
  done("/mis/alertas", { ok: "rule_created" });
}

export async function toggleRule(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) {
    const rule = await prisma.alertRule.findFirst({ where: { id: id.data, userId: user.id } });
    if (rule) await prisma.alertRule.update({ where: { id: rule.id }, data: { enabled: !rule.enabled } });
  }
  done("/mis/alertas", { ok: "updated" });
}

export async function deleteRule(formData: FormData) {
  const user = await requireUser();
  const id = uuid.safeParse(formData.get("id"));
  if (id.success) await prisma.alertRule.deleteMany({ where: { id: id.data, userId: user.id } });
  done("/mis/alertas", { ok: "deleted" });
}
