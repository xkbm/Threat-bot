export const LANGS = ['es', 'en', 'pt', 'fr', 'de', 'it'] as const;
export type Lang = (typeof LANGS)[number];
export const DEFAULT_LANG: Lang = 'es';

export const OG_LOCALE: Record<Lang, string> = {
  es: 'es_ES',
  en: 'en_US',
  pt: 'pt_BR',
  fr: 'fr_FR',
  de: 'de_DE',
  it: 'it_IT',
};

export const INTL_TAG: Record<Lang, string> = {
  es: 'es-ES',
  en: 'en',
  pt: 'pt-BR',
  fr: 'fr',
  de: 'de',
  it: 'it',
};

export const LANG_NAMES: Record<Lang, string> = {
  es: 'Español',
  en: 'English',
  pt: 'Português',
  fr: 'Français',
  de: 'Deutsch',
  it: 'Italiano',
};

export const LANG_SHORT: Record<Lang, string> = {
  es: 'ES',
  en: 'EN',
  pt: 'PT',
  fr: 'FR',
  de: 'DE',
  it: 'IT',
};

export function isLang(value: string): value is Lang {
  return (LANGS as readonly string[]).includes(value);
}

export function homePath(lang: Lang): string {
  return lang === 'es' ? '/' : `/${lang}/`;
}

/** Devuelve la ruta de `base` (por ejemplo `/` o `/privacidad/`) en el idioma dado. */
export function pagePath(lang: Lang, base: string): string {
  if (lang === 'es') return base;
  if (base === '/') return `/${lang}/`;
  return `/${lang}${base}`;
}

export function stripLang(pathname: string): { lang: Lang; base: string } {
  const match = pathname.match(/^\/(en|pt|fr|de|it)(\/.*)?$/);
  if (match && isLang(match[1])) {
    const base = match[2] || '/';
    return { lang: match[1], base };
  }
  return { lang: 'es', base: pathname || '/' };
}

/** Página thanks: solo existe en español; el resto de idiomas vuelve a su home. */
export function hasTranslation(base: string): boolean {
  return base === '/' || base === '/privacidad/' || base === '/terminos/';
}

export function localizedPath(lang: Lang, pathname: string): string {
  const { base } = stripLang(pathname);
  if (!hasTranslation(base)) return homePath(lang);
  return pagePath(lang, base);
}
