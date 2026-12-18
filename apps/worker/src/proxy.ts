import { EnvHttpProxyAgent, setGlobalDispatcher } from "undici";

/** Si hay un proxy HTTP(S) configurado en el entorno, fetch lo usa. */
export function configureProxy() {
  if (process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy) {
    setGlobalDispatcher(new EnvHttpProxyAgent());
  }
}
