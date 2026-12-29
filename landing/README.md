# Threat — landing

Web pública del bot (`threatbot.pages.dev`). Astro 7 + Tailwind 4, estática en Cloudflare Pages.

```sh
bun install
bun run dev
bun run build
```

`bun.lock` fija las versiones. `trustedDependencies` en `package.json` permite los
scripts de instalación de `esbuild` y `sharp`, que Bun bloquea por defecto.

Cloudflare Pages: directorio raíz `landing`, comando `bun run build`, salida `dist`.
