import i18n from "i18next";
import { initReactI18next } from "react-i18next";

import { en } from "./en";
import { tr } from "./tr";

export type Language = "tr" | "en";
const STORAGE_KEY = "shadowspace.language";

function storedLanguage(): Language {
  try {
    return localStorage.getItem(STORAGE_KEY) === "en" ? "en" : "tr";
  } catch {
    return "tr";
  }
}

void i18n.use(initReactI18next).init({
  resources: { tr: { translation: tr }, en: { translation: en } },
  lng: storedLanguage(),
  fallbackLng: "tr",
  interpolation: { escapeValue: false }, // React escapes output
});
function syncDocumentLanguage(language: string): void {
  // There is no document when pages are server-rendered in tests.
  if (typeof document !== "undefined") document.documentElement.lang = language;
}
syncDocumentLanguage(i18n.language);

export function setLanguage(language: Language): void {
  void i18n.changeLanguage(language);
  syncDocumentLanguage(language);
  try {
    localStorage.setItem(STORAGE_KEY, language);
  } catch {
    // Remembering the choice is only a convenience.
  }
}

export function useLanguage(): Language {
  return i18n.language === "en" ? "en" : "tr";
}

export default i18n;
