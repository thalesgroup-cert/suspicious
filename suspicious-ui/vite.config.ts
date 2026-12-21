import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { boneyardPlugin } from "boneyard-js/vite";
import path from "node:path";

export default defineConfig({
  plugins: [
    react(),
    {
      // The 3D map's libraries must load only with the lazy map: fail the build if any chunk the entry loads
      // statically (vendor, or one it imports) holds a three.js module.
      name: "three-stays-out-of-the-entry",
      generateBundle(_options, bundle) {
        const heavy = /[\\/]node_modules[\\/](three|@react-three)[\\/]/;
        const seen = new Set<string>();
        const walk = (file: string) => {
          const chunk = bundle[file];
          if (seen.has(file) || chunk?.type !== "chunk") return;
          seen.add(file);
          if (Object.keys(chunk.modules).some((m) => heavy.test(m))) {
            this.error(`A three.js module is in ${file}, which the entry loads on every page; widen manualChunks in vite.config.ts.`);
          }
          chunk.imports.forEach(walk);
        };
        for (const chunk of Object.values(bundle)) if (chunk.type === "chunk" && chunk.isEntry) walk(chunk.fileName);
      },
    },
    boneyardPlugin({
      out: "./src/bones",
      framework: "react",
    }),
  ],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src")
    }
  },
  server: {
    host: true,
    port: 5173,
    strictPort: true,
    // Optional local dev convenience:
    // proxy API calls to your backend to avoid CORS in dev.
    proxy: {
      "/api": {
        target: "http://localhost:8000",
        changeOrigin: true
      }
    }
  },
  build: {
    sourcemap: false,
    outDir: "dist",
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return;
          // three.js and react-three-fiber/drei are only reached from the lazy 3D map on /campaigns.
          // Left out of the shared "vendor" chunk, which the entry loads on every page, the bundler
          // keeps them in the chunk(s) that import() pulls in.
          if (/[\\/]node_modules[\\/](three|three-stdlib|@react-three|react-reconciler|its-fine|suspend-react|react-use-measure|debounce|meshline|maath|camera-controls|stats-gl|stats\.js|detect-gpu|hls\.js|@monogrid|three-mesh-bvh|troika-[^\\/]+|bidi-js|webgl-sdf-generator|potpack|fflate|draco3d)[\\/]/.test(id)) return;
          if (
            id.includes("/react/") ||
            id.includes("/react-dom/") ||
            id.includes("react-router")
          ) return "vendor-react";
          if (id.includes("@mui") || id.includes("@emotion")) return "vendor-mui";
          if (id.includes("recharts") || id.includes("/d3")) return "vendor-charts";
          if (id.includes("@tanstack")) return "vendor-query";
          return "vendor";
        },
      },
    },
  }
});
