import { defineConfig } from 'astro/config';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  output: 'static',
  vite: {
    plugins: [tailwindcss()],
  },
  // shortcut: el dominio está hardcodeado en los .astro y en public/robots.txt en vez de
  // leerse de aquí. Cambiar de dominio son ~17 reemplazos. Centralizar cuando cambie dos
  // veces, no antes.
  site: 'https://threatbot.pages.dev',
  // /thanks/ es noindex: no debe aparecer en el sitemap.
  integrations: [sitemap({ filter: (page) => !page.includes('/thanks') })],
});
