#!/usr/bin/env node
import { runGrantboundCli } from '../cli.js';

const result = await runGrantboundCli({ argv: process.argv.slice(2) });
process.exit(result.exitCode);
