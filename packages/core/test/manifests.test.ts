import { describe, expect, it } from "vitest";
import { detectManifest, ManifestError, normalizePypiName, parseManifest } from "../src/manifests.js";

describe("manifiestos", () => {
  it("package.json: versiones exactas y rangos; ignora git y archivos", () => {
    const r = parseManifest("package.json", JSON.stringify({
      dependencies: { lodash: "4.17.20", express: "^4.18.2", "@scope/pkg": "=1.0.0", mine: "file:../mine", gh: "github:user/repo" },
      devDependencies: { vitest: "~3.2.0" },
    }));
    expect(r.items).toEqual([
      { ecosystem: "npm", packageName: "lodash", version: "4.17.20", spec: "4.17.20" },
      { ecosystem: "npm", packageName: "express", version: undefined, spec: "^4.18.2" },
      { ecosystem: "npm", packageName: "@scope/pkg", version: "1.0.0", spec: "=1.0.0" },
      { ecosystem: "npm", packageName: "vitest", version: undefined, spec: "~3.2.0" },
    ]);
    expect(r.skipped).toEqual(["mine@file:../mine", "gh@github:user/repo"]);
  });

  it("package-lock.json v3 trae versiones exactas, también de dependencias anidadas", () => {
    const lock = { lockfileVersion: 3, packages: { "": { name: "app" }, "node_modules/lodash": { version: "4.17.20" }, "node_modules/a/node_modules/@x/y": { version: "2.0.0" }, "node_modules/local": { link: true } } };
    const r = parseManifest("cualquiera.json", JSON.stringify(lock));
    expect(r.kind).toBe("package-lock.json");
    expect(r.items.map((i) => `${i.packageName}@${i.version}`)).toEqual(["lodash@4.17.20", "@x/y@2.0.0"]);
  });

  it("requirements.txt: ==, rangos, extras, marcadores y comentarios", () => {
    const r = parseManifest("requirements.txt", ["# comentario", "Django==4.2.0", "requests[socks]>=2.31 ; python_version > '3.8'", "Flask_Login", "-r otros.txt", "pkg @ https://x/y.whl", "zope.interface===6.0  # pin"].join("\n"));
    expect(r.items).toEqual([
      { ecosystem: "PyPI", packageName: "django", version: "4.2.0", spec: "==4.2.0" },
      { ecosystem: "PyPI", packageName: "requests", version: undefined, spec: ">=2.31" },
      { ecosystem: "PyPI", packageName: "flask-login", version: undefined, spec: undefined },
      { ecosystem: "PyPI", packageName: "zope-interface", version: "6.0", spec: "===6.0" },
    ]);
    expect(r.skipped).toEqual(["-r otros.txt", "pkg @ https://x/y.whl"]);
  });

  it("pom.xml: resuelve propiedades y rechaza ENTITY", () => {
    const pom = `<project><version>1.0</version><properties><log4j.version>2.14.1</log4j.version></properties>
      <dependencies>
        <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
        <!-- <dependency><groupId>x</groupId><artifactId>comentada</artifactId><version>1</version></dependency> -->
        <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId></dependency>
        <dependency><groupId>a</groupId><artifactId>b</artifactId><version>[1.0,2.0)</version></dependency>
      </dependencies></project>`;
    expect(parseManifest("pom.xml", pom).items).toEqual([
      { ecosystem: "Maven", packageName: "org.apache.logging.log4j:log4j-core", version: "2.14.1", spec: "2.14.1" },
      { ecosystem: "Maven", packageName: "com.google.guava:guava" },
      { ecosystem: "Maven", packageName: "a:b", version: undefined, spec: "[1.0,2.0)" },
    ]);
    expect(() => parseManifest("pom.xml", `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><project/>`)).toThrow(ManifestError);
  });

  it("go.mod: bloque require y require suelto", () => {
    const r = parseManifest("go.mod", "module x\n\ngo 1.22\n\nrequire golang.org/x/net v0.17.0\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0 // indirect\n\tgopkg.in/yaml.v3 v3.0.1\n)\n");
    expect(r.items.map((i) => `${i.packageName}@${i.version}`)).toEqual(["golang.org/x/net@0.17.0", "github.com/gin-gonic/gin@1.9.0", "gopkg.in/yaml.v3@3.0.1"]);
  });

  it("detecta el tipo por contenido y rechaza lo desconocido", () => {
    expect(detectManifest("deps.txt", "module example.com/x\n")).toBe("go.mod");
    expect(() => parseManifest("foto.png", "\x89PNG")).toThrow(/Formato no reconocido/);
    expect(normalizePypiName("Zope_Interface.Foo")).toBe("zope-interface-foo");
  });
});
