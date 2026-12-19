# Publicar ThreatPulse gratis: Vercel + Neon + GitHub Actions

| Parte | Dónde corre | Plan gratis (diciembre 2026) |
| --- | --- | --- |
| Web (Next.js) | Vercel Hobby | 1 M de invocaciones y 4 h de CPU activa por mes. Solo uso no comercial. |
| Base de datos | Neon Free | 1 GB por proyecto, 100 horas-CU por mes, se duerme a los 5 minutos sin uso. |
| Worker (ingesta, alertas, IA) | GitHub Actions, tarea programada | Repositorio privado: unos 2.000 minutos por mes incluidos. Público: sin límite. |

```
Visitantes ──► Vercel (web) ──► Neon (Postgres) ◄── GitHub Actions cada 2 h (worker: fuentes, puntajes, alertas, IA)
```

Diferencias con la instalación con Docker:

- **Los datos se actualizan cada 2 horas** (cada hora con el repositorio público), no cada pocos minutos. Las alertas salen al final de cada pasada.
- **Eventos en vivo por consulta**: en Vercel la web no abre conexiones largas; cada pestaña visible pregunta cada 2 minutos (`LIVE_MODE=poll`). Así la base puede dormirse y no se gastan las horas gratis.
- **Límites de pedidos en Postgres** (`RATE_LIMIT_STORE=postgres`): cada instancia de Vercel tiene su propia memoria, así que el contador se comparte en la base.
- Redis no hace falta.

Hoy la base de desarrollo, con unas 12.000 amenazas de 30 días, pesa 193 MB: entra holgada en el 1 GB de Neon.

---

## 1. Base de datos en Neon

1. Creá una cuenta en https://neon.tech (podés entrar con GitHub). No pide tarjeta.
2. **New project**: nombre `threatpulse`, Postgres 17, región **AWS US East 1 (N. Virginia)**, la misma que usa la web en Vercel.
3. En **Connect** copiá dos cadenas de conexión (las dos terminan en `?sslmode=require`):
   - **Pooled** (con `-pooler` en el host): para la web.
   - **Direct** (sin `-pooler`): para el worker y las migraciones.

Guardalas en un lugar seguro. No las pegues en chats ni las subas al repositorio.

## 2. Secretos que vas a necesitar

En tu computadora, dentro del repositorio:

```bash
openssl rand -base64 48                          # AUTH_SECRET (el mismo en Vercel y en GitHub)
pnpm --filter @threatpulse/web hash-password     # ADMIN_PASSWORD_HASH (pide la contraseña sin mostrarla)
```

En Windows sin `openssl`: `node -e "console.log(require('crypto').randomBytes(48).toString('base64'))"`.

## 3. Worker en GitHub Actions

En el repositorio de GitHub, **Settings → Secrets and variables → Actions**:

**Secrets** (pestaña *Secrets*):

| Nombre | Valor |
| --- | --- |
| `DATABASE_URL` | cadena **Direct** de Neon |
| `AUTH_SECRET` | el del paso 2 |
| `NVD_API_KEY` | opcional, recomendada |
| `ABUSECH_AUTH_KEY` | opcional (sin ella no corren ThreatFox, URLhaus ni MalwareBazaar) |
| `ANTHROPIC_API_KEY` | opcional (resúmenes con IA; tiene costo por uso) |
| `SMTP_URL` | opcional, para alertas por email: `smtp://usuario:clave@smtp.proveedor.com:587` |

No hace falta un `GITHUB_TOKEN`: el workflow usa el suyo.

**Variables** (pestaña *Variables*):

| Nombre | Valor |
| --- | --- |
| `SITE_URL` | la dirección pública, por ejemplo `https://threatpulse.vercel.app` o tu dominio |
| `CONTACT_URL` | URL o email de contacto para el User-Agent (lo piden NVD y otras fuentes) |
| `MAIL_FROM` | opcional, por ejemplo `ThreatPulse <alertas@tudominio.com>` |

Después: **Actions → Worker → Run workflow**. La primera pasada aplica las migraciones y carga los últimos
30 días; puede tardar hasta 40 minutos (lo que queda sigue en la próxima). El resumen del job muestra una
tabla con cada fuente. Desde ahí corre sola cada 2 horas.

Para que corra cada hora, con el repositorio público, cambiá en `.github/workflows/worker.yml` el cron a `"7 * * * *"`.

## 4. Web en Vercel

1. Creá una cuenta en https://vercel.com con tu GitHub (plan Hobby, sin tarjeta).
2. **Add New → Project** e importá el repositorio `ThreatPulse`.
3. **Root Directory**: `apps/web`. El resto lo toma de `apps/web/vercel.json`.
4. **Environment Variables**:

| Nombre | Valor |
| --- | --- |
| `DATABASE_URL` | cadena **Pooled** de Neon |
| `AUTH_SECRET` | el del paso 2 (el mismo que en GitHub) |
| `ADMIN_EMAIL` | tu email de administrador |
| `ADMIN_PASSWORD_HASH` | el del paso 2 |
| `SITE_URL` | la dirección pública |
| `AI_ENABLED` | `0` si no querés mostrar resúmenes con IA |

5. **Deploy**. Cuando termine, entrá a `/fuentes`: tiene que mostrar las corridas del worker.

Cada push a `main` vuelve a publicar la web. Si un cambio trae migraciones, el workflow del worker las aplica al mergear.

## 5. Dominio propio (opcional)

Con un dominio propio (unos US$10–15 por año) el sitio se ve como un proyecto serio y no como una prueba.
En Vercel: **Settings → Domains → Add**, y seguí las instrucciones de DNS. Después actualizá `SITE_URL` en Vercel y en GitHub.

## Verificación

- `https://<tu-sitio>/api/health` responde `{"ok":true}`.
- `/panel` muestra datos y el indicador "En vivo".
- `/fuentes` lista las corridas con su estado.
- `curl -I https://<tu-sitio>/` muestra `content-security-policy` con nonce y `strict-transport-security`.

## Límites a vigilar

- **Neon**: el panel de Neon muestra las horas-CU usadas. Cada pasada del worker despierta la base unos minutos; con visitas moderadas entra en las 100 horas.
- **GitHub Actions**: **Settings → Billing** muestra los minutos usados. Cada pasada consume 3 o 4 minutos más lo que tarden las fuentes.
- **Vercel**: si se pasa del plan gratis, Vercel pausa el proyecto hasta el mes siguiente; no cobra.
