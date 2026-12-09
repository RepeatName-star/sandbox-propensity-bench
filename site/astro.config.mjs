import { defineConfig } from "astro/config";

// GitHub Pages default address (no custom domain): https://<owner>.github.io/sandbox-propensity-bench/
export default defineConfig({
  site: process.env.SPB_SITE ?? "https://repeatname-star.github.io",
  base: "/sandbox-propensity-bench/",
  trailingSlash: "always",
  build: { format: "directory" },
});
