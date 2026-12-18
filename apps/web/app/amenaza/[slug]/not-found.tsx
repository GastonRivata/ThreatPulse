import Link from "next/link";
import { getTranslations } from "next-intl/server";

export default async function NotFound() {
  const t = await getTranslations("threat");
  return (
    <div className="space-y-3 py-12 text-center">
      <p>{t("notFound")}</p>
      <Link href="/" className="underline">{t("backToList")}</Link>
    </div>
  );
}
