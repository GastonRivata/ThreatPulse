-- AlterTable
ALTER TABLE "saved_view" ADD COLUMN     "feed_token" TEXT NOT NULL DEFAULT replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '');

-- AlterTable
ALTER TABLE "threat" ADD COLUMN     "ai_generated_at" TIMESTAMP(3),
ADD COLUMN     "ai_input_hash" TEXT,
ADD COLUMN     "ai_model" TEXT,
ADD COLUMN     "ai_summary" TEXT;

-- CreateIndex
CREATE UNIQUE INDEX "saved_view_feed_token_key" ON "saved_view"("feed_token");

-- CreateIndex
CREATE INDEX "threat_updated_at_id_idx" ON "threat"("updated_at" DESC, "id");

