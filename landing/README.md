# Threat — landing

Web pública del bot (`tbot-dc.vercel.app`). Astro 7 + Tailwind 4, SSR en Vercel.

```sh
bun install
bun run dev
bun run build
```

`bun.lock` fija las versiones. `trustedDependencies` en `package.json` permite los
scripts de instalación de `esbuild` y `sharp`, que Bun bloquea por defecto.

En Windows el build con el adaptador de Vercel puede fallar al empaquetar por symlinks;
Vercel construye en Linux y funciona.
