// Copyright 2026 Noel Kirthiraj
// SPDX-License-Identifier: Apache-2.0
import react from "@vitejs/plugin-react";
import { defineConfig } from "vitest/config";

// The gateway serves the built console at /console. In development, `npm run dev` proxies the
// API to a gateway on localhost:8080.
export default defineConfig({
  base: "/console/",
  plugins: [react()],
  server: {
    proxy: { "/v1": "http://localhost:8080", "/.well-known": "http://localhost:8080" },
  },
  test: { environment: "node" },
});
