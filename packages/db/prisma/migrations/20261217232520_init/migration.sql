-- Extensiones para búsqueda full-text y similitud
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS unaccent;

-- CreateEnum
CREATE TYPE "ThreatType" AS ENUM ('vulnerability', 'exploit', 'malware', 'ransomware', 'campaign', 'phishing', 'data_breach', 'ioc_batch');

-- CreateEnum
CREATE TYPE "Severity" AS ENUM ('none', 'low', 'medium', 'high', 'critical', 'unknown');

-- CreateEnum
CREATE TYPE "SourceTier" AS ENUM ('A', 'B', 'C', 'D');

-- CreateEnum
CREATE TYPE "ConfidenceLabel" AS ENUM ('confirmed', 'probable', 'unconfirmed');

-- CreateEnum
CREATE TYPE "IocType" AS ENUM ('ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email');

-- CreateEnum
CREATE TYPE "ReferenceKind" AS ENUM ('advisory', 'patch', 'exploit', 'writeup', 'detection_rule', 'vendor', 'other');

-- CreateEnum
CREATE TYPE "RemediationKind" AS ENUM ('upgrade', 'mitigation', 'workaround', 'config', 'verify', 'detection');

-- CreateEnum
CREATE TYPE "RemediationOrigin" AS ENUM ('source', 'template', 'ai');

-- CreateEnum
CREATE TYPE "TimelineKind" AS ENUM ('first_signal', 'published', 'vendor_advisory', 'patch_released', 'poc_public', 'kev_added', 'epss_jump', 'rejected');

-- CreateEnum
CREATE TYPE "RunStatus" AS ENUM ('running', 'success', 'partial', 'failed', 'skipped');

-- CreateEnum
CREATE TYPE "DedupStatus" AS ENUM ('pending', 'merged', 'rejected');

-- CreateTable
CREATE TABLE "source" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "homepage" TEXT NOT NULL,
    "terms_url" TEXT,
    "kind" TEXT NOT NULL,
    "tier" "SourceTier" NOT NULL,
    "base_trust" INTEGER NOT NULL,
    "every" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT true,
    "cursor" JSONB,
    "etag" TEXT,
    "last_modified" TEXT,
    "last_success_at" TIMESTAMP(3),
    "last_error_at" TIMESTAMP(3),
    "last_error" TEXT,
    "consecutive_failures" INTEGER NOT NULL DEFAULT 0,
    "paused_until" TIMESTAMP(3),
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "source_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ingest_run" (
    "id" UUID NOT NULL,
    "source_id" TEXT NOT NULL,
    "started_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finished_at" TIMESTAMP(3),
    "status" "RunStatus" NOT NULL DEFAULT 'running',
    "http_status" INTEGER,
    "fetched" INTEGER NOT NULL DEFAULT 0,
    "created" INTEGER NOT NULL DEFAULT 0,
    "updated" INTEGER NOT NULL DEFAULT 0,
    "rejected" INTEGER NOT NULL DEFAULT 0,
    "error" TEXT,
    "trigger" TEXT NOT NULL DEFAULT 'schedule',

    CONSTRAINT "ingest_run_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "threat" (
    "id" UUID NOT NULL,
    "slug" TEXT NOT NULL,
    "type" "ThreatType" NOT NULL,
    "title" TEXT NOT NULL,
    "summary_plain" TEXT,
    "summary_technical" TEXT,
    "severity" "Severity" NOT NULL DEFAULT 'unknown',
    "cvss31_score" DOUBLE PRECISION,
    "cvss31_vector" TEXT,
    "cvss40_score" DOUBLE PRECISION,
    "cvss40_vector" TEXT,
    "attack_vector" TEXT,
    "privileges_required" TEXT,
    "user_interaction" TEXT,
    "epss_score" DOUBLE PRECISION,
    "epss_percentile" DOUBLE PRECISION,
    "epss_date" DATE,
    "is_kev" BOOLEAN NOT NULL DEFAULT false,
    "kev_added_at" DATE,
    "kev_due_date" DATE,
    "kev_ransomware" BOOLEAN NOT NULL DEFAULT false,
    "kev_required_action" TEXT,
    "has_public_exploit" BOOLEAN NOT NULL DEFAULT false,
    "has_patch" BOOLEAN NOT NULL DEFAULT false,
    "is_rejected" BOOLEAN NOT NULL DEFAULT false,
    "priority_score" INTEGER NOT NULL DEFAULT 0,
    "priority_band" TEXT NOT NULL DEFAULT 'P4',
    "priority_explain" JSONB,
    "confidence_score" INTEGER NOT NULL DEFAULT 0,
    "confidence_label" "ConfidenceLabel" NOT NULL DEFAULT 'unconfirmed',
    "confidence_explain" JSONB,
    "first_seen_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "published_at" TIMESTAMP(3),
    "modified_at" TIMESTAMP(3),
    "source_count" INTEGER NOT NULL DEFAULT 0,
    "merged_into_id" UUID,
    "needs_rescore" BOOLEAN NOT NULL DEFAULT true,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "threat_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "threat_identifier" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "scheme" TEXT NOT NULL,
    "value" TEXT NOT NULL,

    CONSTRAINT "threat_identifier_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "source_report" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "source_id" TEXT NOT NULL,
    "external_id" TEXT NOT NULL,
    "publisher" TEXT NOT NULL,
    "url" TEXT,
    "title" TEXT NOT NULL,
    "excerpt" TEXT,
    "published_at" TIMESTAMP(3),
    "modified_at" TIMESTAMP(3),
    "fetched_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "content_hash" TEXT NOT NULL,
    "claims" JSONB NOT NULL,

    CONSTRAINT "source_report_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "affected_product" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "source_id" TEXT NOT NULL,
    "vendor" TEXT,
    "product" TEXT,
    "cpe" TEXT,
    "ecosystem" TEXT,
    "package_name" TEXT,
    "purl" TEXT,
    "language" TEXT,
    "platforms" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "ranges" JSONB,
    "fixed_versions" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "key" TEXT NOT NULL,

    CONSTRAINT "affected_product_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "remediation" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "source_id" TEXT,
    "kind" "RemediationKind" NOT NULL,
    "text" TEXT NOT NULL,
    "fixed_version" TEXT,
    "origin" "RemediationOrigin" NOT NULL DEFAULT 'source',
    "source_url" TEXT,
    "key" TEXT NOT NULL,

    CONSTRAINT "remediation_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "reference" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "url" TEXT NOT NULL,
    "kind" "ReferenceKind" NOT NULL DEFAULT 'other',
    "source_id" TEXT,

    CONSTRAINT "reference_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ioc" (
    "id" UUID NOT NULL,
    "threat_id" UUID,
    "source_id" TEXT NOT NULL,
    "type" "IocType" NOT NULL,
    "value" TEXT NOT NULL,
    "first_seen" TIMESTAMP(3),
    "last_seen" TIMESTAMP(3),
    "confidence" INTEGER,

    CONSTRAINT "ioc_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "timeline_event" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "kind" "TimelineKind" NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "source_id" TEXT,
    "note" TEXT,

    CONSTRAINT "timeline_event_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "cwe" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "owasp_category" TEXT,

    CONSTRAINT "cwe_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "threat_cwe" (
    "threat_id" UUID NOT NULL,
    "cwe_id" TEXT NOT NULL,

    CONSTRAINT "threat_cwe_pkey" PRIMARY KEY ("threat_id","cwe_id")
);

-- CreateTable
CREATE TABLE "attack_technique" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "tactic" TEXT NOT NULL,

    CONSTRAINT "attack_technique_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "threat_technique" (
    "threat_id" UUID NOT NULL,
    "technique_id" TEXT NOT NULL,

    CONSTRAINT "threat_technique_pkey" PRIMARY KEY ("threat_id","technique_id")
);

-- CreateTable
CREATE TABLE "tag" (
    "id" UUID NOT NULL,
    "threat_id" UUID NOT NULL,
    "kind" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "aliases" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "tag_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "dedup_candidate" (
    "id" UUID NOT NULL,
    "threat_a" UUID NOT NULL,
    "threat_b" UUID NOT NULL,
    "similarity" DOUBLE PRECISION NOT NULL,
    "reason" TEXT NOT NULL,
    "status" "DedupStatus" NOT NULL DEFAULT 'pending',
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolved_at" TIMESTAMP(3),

    CONSTRAINT "dedup_candidate_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "epss_score" (
    "cve" TEXT NOT NULL,
    "score" DOUBLE PRECISION NOT NULL,
    "percentile" DOUBLE PRECISION NOT NULL,
    "date" DATE NOT NULL,
    "previous" DOUBLE PRECISION,

    CONSTRAINT "epss_score_pkey" PRIMARY KEY ("cve")
);

-- CreateIndex
CREATE INDEX "ingest_run_source_id_started_at_idx" ON "ingest_run"("source_id", "started_at" DESC);

-- CreateIndex
CREATE UNIQUE INDEX "threat_slug_key" ON "threat"("slug");

-- CreateIndex
CREATE INDEX "threat_published_at_idx" ON "threat"("published_at" DESC);

-- CreateIndex
CREATE INDEX "threat_priority_score_idx" ON "threat"("priority_score" DESC);

-- CreateIndex
CREATE INDEX "threat_is_kev_cvss31_score_idx" ON "threat"("is_kev", "cvss31_score");

-- CreateIndex
CREATE INDEX "threat_epss_score_idx" ON "threat"("epss_score" DESC);

-- CreateIndex
CREATE INDEX "threat_type_published_at_idx" ON "threat"("type", "published_at" DESC);

-- CreateIndex
CREATE INDEX "threat_identifier_threat_id_idx" ON "threat_identifier"("threat_id");

-- CreateIndex
CREATE UNIQUE INDEX "threat_identifier_scheme_value_key" ON "threat_identifier"("scheme", "value");

-- CreateIndex
CREATE INDEX "source_report_threat_id_idx" ON "source_report"("threat_id");

-- CreateIndex
CREATE UNIQUE INDEX "source_report_source_id_external_id_key" ON "source_report"("source_id", "external_id");

-- CreateIndex
CREATE INDEX "affected_product_ecosystem_package_name_idx" ON "affected_product"("ecosystem", "package_name");

-- CreateIndex
CREATE INDEX "affected_product_language_idx" ON "affected_product"("language");

-- CreateIndex
CREATE INDEX "affected_product_vendor_product_idx" ON "affected_product"("vendor", "product");

-- CreateIndex
CREATE UNIQUE INDEX "affected_product_threat_id_source_id_key_key" ON "affected_product"("threat_id", "source_id", "key");

-- CreateIndex
CREATE UNIQUE INDEX "remediation_threat_id_key_key" ON "remediation"("threat_id", "key");

-- CreateIndex
CREATE UNIQUE INDEX "reference_threat_id_url_key" ON "reference"("threat_id", "url");

-- CreateIndex
CREATE INDEX "ioc_threat_id_idx" ON "ioc"("threat_id");

-- CreateIndex
CREATE UNIQUE INDEX "ioc_source_id_type_value_key" ON "ioc"("source_id", "type", "value");

-- CreateIndex
CREATE INDEX "timeline_event_threat_id_at_idx" ON "timeline_event"("threat_id", "at");

-- CreateIndex
CREATE UNIQUE INDEX "timeline_event_threat_id_kind_source_id_key" ON "timeline_event"("threat_id", "kind", "source_id");

-- CreateIndex
CREATE INDEX "tag_kind_value_idx" ON "tag"("kind", "value");

-- CreateIndex
CREATE UNIQUE INDEX "tag_threat_id_kind_value_key" ON "tag"("threat_id", "kind", "value");

-- CreateIndex
CREATE UNIQUE INDEX "dedup_candidate_threat_a_threat_b_key" ON "dedup_candidate"("threat_a", "threat_b");

-- CreateIndex
CREATE INDEX "epss_score_score_idx" ON "epss_score"("score" DESC);

-- AddForeignKey
ALTER TABLE "ingest_run" ADD CONSTRAINT "ingest_run_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "source"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "threat_identifier" ADD CONSTRAINT "threat_identifier_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "source_report" ADD CONSTRAINT "source_report_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "source_report" ADD CONSTRAINT "source_report_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "source"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "affected_product" ADD CONSTRAINT "affected_product_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "remediation" ADD CONSTRAINT "remediation_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "reference" ADD CONSTRAINT "reference_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ioc" ADD CONSTRAINT "ioc_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ioc" ADD CONSTRAINT "ioc_source_id_fkey" FOREIGN KEY ("source_id") REFERENCES "source"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "timeline_event" ADD CONSTRAINT "timeline_event_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "threat_cwe" ADD CONSTRAINT "threat_cwe_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "threat_cwe" ADD CONSTRAINT "threat_cwe_cwe_id_fkey" FOREIGN KEY ("cwe_id") REFERENCES "cwe"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "threat_technique" ADD CONSTRAINT "threat_technique_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "threat_technique" ADD CONSTRAINT "threat_technique_technique_id_fkey" FOREIGN KEY ("technique_id") REFERENCES "attack_technique"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "tag" ADD CONSTRAINT "tag_threat_id_fkey" FOREIGN KEY ("threat_id") REFERENCES "threat"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ---------------------------------------------------------------------------
-- Búsqueda full-text (Prisma no modela tsvector: se mantiene en SQL)
-- ---------------------------------------------------------------------------
ALTER TABLE "threat" ADD COLUMN "search_vector" tsvector;
CREATE INDEX "threat_search_vector_idx" ON "threat" USING GIN ("search_vector");
CREATE INDEX "threat_title_trgm_idx" ON "threat" USING GIN ("title" gin_trgm_ops);
CREATE INDEX "affected_product_package_trgm_idx" ON "affected_product" USING GIN ("package_name" gin_trgm_ops);
CREATE INDEX "ioc_value_trgm_idx" ON "ioc" USING GIN ("value" gin_trgm_ops);
CREATE INDEX "threat_identifier_value_trgm_idx" ON "threat_identifier" USING GIN ("value" gin_trgm_ops);

-- unaccent() no es IMMUTABLE; este envoltorio fijo al diccionario sí, y se puede usar en índices.
CREATE OR REPLACE FUNCTION tp_unaccent(text) RETURNS text
  LANGUAGE sql IMMUTABLE PARALLEL SAFE STRICT
  AS $$ SELECT public.unaccent('public.unaccent'::regdictionary, $1) $$;

-- Recalcula el vector de búsqueda de una amenaza.
-- Pesos: A = identificadores y título, B = fabricante/producto/paquete, C = descripción técnica.
CREATE OR REPLACE FUNCTION threat_refresh_search(tid uuid) RETURNS void
  LANGUAGE sql AS $$
  UPDATE "threat" t SET "search_vector" =
      setweight(to_tsvector('simple', coalesce((SELECT string_agg(value, ' ') FROM "threat_identifier" WHERE threat_id = tid), '')), 'A')
   || setweight(to_tsvector('simple', tp_unaccent(coalesce(t.title, ''))), 'A')
   || setweight(to_tsvector('simple', tp_unaccent(coalesce((
        SELECT string_agg(concat_ws(' ', vendor, product, package_name, ecosystem, language), ' ')
        FROM "affected_product" WHERE threat_id = tid), ''))), 'B')
   || setweight(to_tsvector('simple', tp_unaccent(left(coalesce(t.summary_technical, ''), 4000))), 'C')
  WHERE t.id = tid;
$$;
