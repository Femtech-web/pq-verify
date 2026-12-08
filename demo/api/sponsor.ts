// Vercel Function: the playground's sponsored relay. Off unless SPONSOR_PRIVATE_KEY and
// VITE_PLAYGROUND_FACTORY are set; see server/sponsor.ts for what it will and will not pay for.
import { createRateLimiter, handleSponsorRequest, sponsorFromEnv } from '../server/sponsor.js';

const sponsor = sponsorFromEnv(process.env);
const allow = createRateLimiter(10, 60 * 60 * 1000);

export function GET(request: Request): Promise<Response> {
  return handleSponsorRequest(request, sponsor, allow);
}

export function POST(request: Request): Promise<Response> {
  return handleSponsorRequest(request, sponsor, allow);
}
