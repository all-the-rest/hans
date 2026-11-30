#!/usr/bin/env node
// Entry point. OpenTUI needs Node 26.4+ with `--experimental-ffi`; see
// package.json and README.md.
import { main } from "./tui.js";

await main();
