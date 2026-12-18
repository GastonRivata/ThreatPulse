/** Desactiva un IoC para mostrarlo sin que sea clickeable: hxxp://ejemplo[.]com, 1.2.3[.]4 */
export function defang(value: string, type?: string): string {
  if (type && ["md5", "sha1", "sha256"].includes(type)) return value;
  let v = value.replace(/^http(s?):\/\//i, (_m, s: string) => `hxxp${s}://`).replace(/^ftp:\/\//i, "fxp://");
  v = v.replace(/@/g, "[@]");
  // Se reemplazan todos los puntos: así ningún tramo del valor queda como un dominio o IP válido.
  v = v.replace(/\./g, "[.]");
  return v;
}

export function refang(value: string): string {
  return value.replace(/\[\.\]/g, ".").replace(/\[@\]/g, "@").replace(/^hxxp/i, "http").replace(/^fxp/i, "ftp");
}
