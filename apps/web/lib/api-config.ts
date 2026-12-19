/** Límites de la API pública (los usa también la documentación OpenAPI). */
export const API_RATE_LIMIT = Number(process.env.API_RATE_LIMIT ?? 60);
export const API_RATE_WINDOW_MS = 60_000;
export const API_MAX_LIMIT = 100;
export const API_DEFAULT_LIMIT = 50;
