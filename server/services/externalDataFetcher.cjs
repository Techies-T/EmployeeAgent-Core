/**
 * External Open Data Fetcher (ZTA Public Direct Compliant)
 * Fetches strictly public market/sports open data with source_url & fetched_at provenance.
 * Never transmits internal PII, credentials, or confidential corporate data.
 *
 * Supported Sources:
 *  1. USD/JPY FX Rate: Frankfurter API (ECB reference) + open.er-api.com fallback
 *  2. MLB / MiLB Official Stats: MLB Stats API (https://statsapi.mlb.com/api/v1)
 */

const DEFAULT_TIMEOUT_MS = 10000;

async function fetchJsonWithTimeout(url, timeoutMs = DEFAULT_TIMEOUT_MS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const res = await fetch(url, {
            method: 'GET',
            headers: {
                'Accept': 'application/json',
                'User-Agent': 'EmployeeAgent-Core-Datamart/1.0'
            },
            signal: controller.signal
        });
        if (!res.ok) {
            throw new Error(`HTTP ${res.status} ${res.statusText} for ${url}`);
        }
        return await res.json();
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Fetch latest USD/JPY exchange rate from public open FX APIs.
 * @returns {Promise<{pair: string, rate: number, date: string, provider: string, source_url: string, fetched_at: string}>}
 */
async function fetchUsdJpyRate() {
    const fetchedAt = new Date().toISOString();
    const primaryUrl = 'https://api.frankfurter.app/latest?from=USD&to=JPY';
    try {
        const data = await fetchJsonWithTimeout(primaryUrl);
        const rate = Number(data?.rates?.JPY);
        if (Number.isFinite(rate) && rate > 0) {
            return {
                pair: 'USD/JPY',
                rate: Number(rate.toFixed(2)),
                date: data.date || fetchedAt.slice(0, 10),
                provider: 'Frankfurter (ECB)',
                source_url: primaryUrl,
                fetched_at: fetchedAt
            };
        }
    } catch (err) {
        console.warn('[ExternalDataFetcher] Frankfurter FX fallback triggered:', err.message);
    }

    const fallbackUrl = 'https://open.er-api.com/v6/latest/USD';
    const fallbackData = await fetchJsonWithTimeout(fallbackUrl);
    const fallbackRate = Number(fallbackData?.rates?.JPY);
    if (!Number.isFinite(fallbackRate) || fallbackRate <= 0) {
        throw new Error('Failed to obtain valid USD/JPY exchange rate from open FX APIs.');
    }
    return {
        pair: 'USD/JPY',
        rate: Number(fallbackRate.toFixed(2)),
        date: (fallbackData.time_last_update_utc ? new Date(fallbackData.time_last_update_utc).toISOString().slice(0, 10) : fetchedAt.slice(0, 10)),
        provider: 'ExchangeRate-API (Open)',
        source_url: fallbackUrl,
        fetched_at: fetchedAt
    };
}

/**
 * Parse MLB innings pitched string (e.g. "142.2" -> 142.67) safely.
 */
function parseInningsPitched(ipVal) {
    if (ipVal === null || ipVal === undefined) return 0;
    const str = String(ipVal).trim();
    const parts = str.split('.');
    const whole = Number(parts[0]) || 0;
    const frac = parts[1] ? Number(parts[1]) : 0;
    if (frac === 1) return Number((whole + 1 / 3).toFixed(2));
    if (frac === 2) return Number((whole + 2 / 3).toFixed(2));
    return Number(whole.toFixed(2));
}

/**
 * Fetch MLB / MiLB (AAA) player statistics from the official MLB Stats API.
 * @param {string} playerName - English player name (e.g. "Trevor Bauer", "Tyler Austin")
 * @param {object} [options]
 * @param {number} [options.season] - Target season year (defaults to latest completed or current year)
 * @param {'pitcher'|'batter'|'auto'} [options.role='auto']
 * @param {'MLB'|'AAA'|'auto'} [options.level='auto']
 */
async function fetchMlbPlayerStats(playerName, options = {}) {
    const cleanName = String(playerName || '').trim();
    if (!cleanName) {
        throw new Error('playerName is required');
    }
    const fetchedAt = new Date().toISOString();
    const targetSeason = Number(options.season) || (new Date().getUTCFullYear());
    const searchUrl = `https://statsapi.mlb.com/api/v1/people/search?names=${encodeURIComponent(cleanName)}`;
    const searchData = await fetchJsonWithTimeout(searchUrl);
    const people = Array.isArray(searchData?.people) ? searchData.people : [];

    if (people.length === 0) {
        throw new Error(`MLB Stats API: No player found matching "${cleanName}"`);
    }

    // Prefer exact fullName match, otherwise first candidate
    const lowerTarget = cleanName.toLowerCase();
    const person = people.find(p => String(p.fullName || '').toLowerCase() === lowerTarget) || people[0];
    const mlbId = person.id;
    const posCode = String(person.primaryPosition?.abbreviation || '').toUpperCase();
    const inferredRole = options.role && options.role !== 'auto'
        ? options.role
        : (posCode === 'P' || posCode === 'TWP' ? 'pitcher' : 'batter');
    const group = inferredRole === 'pitcher' ? 'pitching' : 'hitting';

    // Try MLB (sportId=1) then Triple-A (sportId=11) across targetSeason and previous 2 seasons
    const sportIds = options.level === 'AAA' ? [11, 1] : (options.level === 'MLB' ? [1, 11] : [1, 11]);
    const seasonsToTry = [targetSeason, targetSeason - 1, targetSeason - 2];

    let matchedStat = null;
    let matchedSeason = null;
    let matchedLevel = null;
    let statsUrl = null;

    for (const season of seasonsToTry) {
        for (const sportId of sportIds) {
            const url = `https://statsapi.mlb.com/api/v1/people/${mlbId}/stats?stats=season&group=${group}&season=${season}&sportId=${sportId}`;
            try {
                const statData = await fetchJsonWithTimeout(url);
                const splits = statData?.stats?.[0]?.splits || [];
                if (splits.length > 0 && splits[0]?.stat) {
                    // Use combined/last split if traded mid-season
                    const totalSplit = splits.find(s => !s.team) || splits[splits.length - 1];
                    matchedStat = totalSplit.stat;
                    matchedSeason = season;
                    matchedLevel = sportId === 1 ? 'MLB' : 'AAA';
                    statsUrl = url;
                    break;
                }
            } catch (_) {
                // continue fallback
            }
        }
        if (matchedStat) break;
    }

    if (!matchedStat) {
        throw new Error(`MLB Stats API: Found "${person.fullName}" (ID: ${mlbId}) but no ${group} stats for ${seasonsToTry.join('/')}.`);
    }

    const baseResult = {
        mlb_id: mlbId,
        player_name: person.fullName,
        primary_position: posCode || (inferredRole === 'pitcher' ? 'P' : 'IF'),
        role: inferredRole,
        level: matchedLevel,
        season: matchedSeason,
        source_url: statsUrl,
        fetched_at: fetchedAt
    };

    if (inferredRole === 'pitcher') {
        return {
            ...baseResult,
            whip: Number(matchedStat.whip) || null,
            era: Number(matchedStat.era) || null,
            innings_pitched: parseInningsPitched(matchedStat.inningsPitched),
            wins: Number(matchedStat.wins) || 0,
            losses: Number(matchedStat.losses) || 0,
            saves: Number(matchedStat.saves) || 0,
            strikeouts: Number(matchedStat.strikeOuts) || 0,
            walks: Number(matchedStat.baseOnBalls) || 0,
            games: Number(matchedStat.gamesPlayed) || 0,
            games_started: Number(matchedStat.gamesStarted) || 0
        };
    }

    return {
        ...baseResult,
        ops: Number(matchedStat.ops) || null,
        avg: Number(matchedStat.avg) || null,
        obp: Number(matchedStat.obp) || null,
        slg: Number(matchedStat.slg) || null,
        home_runs: Number(matchedStat.homeRuns) || 0,
        rbi: Number(matchedStat.rbi) || 0,
        plate_appearances: Number(matchedStat.plateAppearances) || 0,
        at_bats: Number(matchedStat.atBats) || 0,
        games: Number(matchedStat.gamesPlayed) || 0
    };
}

module.exports = {
    fetchUsdJpyRate,
    fetchMlbPlayerStats,
    parseInningsPitched
};
