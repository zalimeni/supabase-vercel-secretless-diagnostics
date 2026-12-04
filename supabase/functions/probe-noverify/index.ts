import { handleProbe } from '../_shared/probe.ts';

Deno.serve((req) => handleProbe('probe-noverify', req));
