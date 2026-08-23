'use client';

import { useState } from 'react';
import { Search, Sparkles, Terminal, Clock, Hash } from 'lucide-react';
import LogTable, { EventDetail } from '@/components/LogTable';
import { quickSearch, type LogEvent } from '@/lib/api';

const QUICK_SEARCH_TAGS = [
  { label: 'PowerShell', icon: '⚡', color: 'text-blue-400 border-blue-500/20 bg-blue-500/8' },
  { label: 'Failed Login', icon: '🔒', color: 'text-red-400 border-red-500/20 bg-red-500/8' },
  { label: 'admin', icon: '👤', color: 'text-purple-400 border-purple-500/20 bg-purple-500/8' },
  { label: 'cmd.exe', icon: '💻', color: 'text-green-400 border-green-500/20 bg-green-500/8' },
  { label: 'certutil', icon: '🛡️', color: 'text-amber-400 border-amber-500/20 bg-amber-500/8' },
  { label: 'service install', icon: '⚙️', color: 'text-cyan-400 border-cyan-500/20 bg-cyan-500/8' },
  { label: 'scheduled task', icon: '📅', color: 'text-pink-400 border-pink-500/20 bg-pink-500/8' },
  { label: 'base64', icon: '🔐', color: 'text-orange-400 border-orange-500/20 bg-orange-500/8' },
];

export default function SearchPage() {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<LogEvent[]>([]);
  const [count, setCount] = useState(0);
  const [queryTime, setQueryTime] = useState(0);
  const [loading, setLoading] = useState(false);
  const [searched, setSearched] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<LogEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleSearch = async (term?: string) => {
    const activeQuery = (term ?? query).trim();
    if (!activeQuery) return;

    setLoading(true);
    setSearched(true);
    setError(null);
    if (term) setQuery(term);

    try {
      const res = await quickSearch(activeQuery);
      setResults(res.results);
      setCount(res.count);
      setQueryTime(res.query_time_ms);
    } catch (e) {
      setResults([]);
      setCount(0);
      setQueryTime(0);
      setError(e instanceof Error ? e.message : 'Search failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <div className="flex items-center gap-3 mb-1">
          <h2 className="text-2xl font-bold tracking-tight">Search Logs</h2>
          <div className="flex items-center gap-1 px-2 py-0.5 bg-aegis-accent/10 text-aegis-accent text-[10px] font-bold rounded-full border border-aegis-accent/20">
            <Terminal className="w-3 h-3" />
            SQL-Powered
          </div>
        </div>
        <p className="text-sm text-aegis-muted">
          Full-text search across all ingested log data using DuckDB columnar engine
        </p>
      </div>

      {/* Search Bar */}
      <div className="glass-panel rounded-xl p-1.5 flex gap-2 items-center">
        <div className="flex-1 relative">
          <Search className="absolute left-4 top-1/2 -translate-y-1/2 w-4 h-4 text-aegis-muted" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
            placeholder="Search for IP addresses, usernames, commands, event types..."
            className="w-full bg-aegis-bg border border-aegis-border rounded-lg pl-11 pr-4 py-3 text-sm text-white placeholder:text-aegis-muted/60 focus:outline-none focus:border-aegis-accent focus:shadow-glow transition-all"
          />
        </div>
        <button
          onClick={() => handleSearch()}
          disabled={loading || !query.trim()}
          className="px-6 py-3 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-lg text-sm font-semibold transition-all disabled:opacity-40 flex items-center gap-2 shrink-0 shadow-lg shadow-blue-500/20"
        >
          {loading ? (
            <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
          ) : (
            <Sparkles className="w-4 h-4" />
          )}
          {loading ? 'Searching...' : 'Search'}
        </button>
      </div>

      {/* Quick Search Tags */}
      <div className="flex flex-wrap gap-2 items-center">
        <span className="text-[10px] font-bold text-aegis-muted uppercase tracking-wider mr-1">
          Quick Search:
        </span>
        {QUICK_SEARCH_TAGS.map(({ label, icon, color }) => (
          <button
            key={label}
            onClick={() => handleSearch(label)}
            className={`inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border transition-all hover:scale-105 ${color}`}
          >
            <span>{icon}</span>
            {label}
          </button>
        ))}
      </div>

      {/* Results Meta */}
      {searched && !error && (
        <div className="flex items-center gap-4 text-xs text-aegis-muted">
          <div className="flex items-center gap-1.5">
            <Hash className="w-3 h-3" />
            <span className="font-mono text-white font-medium">{count}</span> results
          </div>
          <div className="flex items-center gap-1.5">
            <Clock className="w-3 h-3" />
            <span className="font-mono text-white font-medium">{queryTime.toFixed(1)}</span>ms
          </div>
          <div className="h-3 w-px bg-aegis-border" />
          <span>query: <span className="font-mono text-aegis-accent">&quot;{query}&quot;</span></span>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-red-500/30 bg-red-500/10 px-5 py-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Results */}
      {loading ? (
        <div className="flex justify-center py-16">
          <div className="text-center">
            <div className="w-10 h-10 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin mx-auto mb-3" />
            <p className="text-sm text-aegis-muted">Querying DuckDB...</p>
          </div>
        </div>
      ) : (
        searched && (
          results.length > 0 ? (
            <LogTable events={results} onEventClick={setSelectedEvent} />
          ) : (
            <div className="bg-aegis-panel border border-aegis-border rounded-xl p-14 text-center">
              <Search className="w-12 h-12 text-aegis-muted/40 mx-auto mb-3" />
              <p className="text-aegis-muted font-medium mb-1">No results found</p>
              <p className="text-xs text-aegis-muted">
                Try different keywords or use the quick search tags above
              </p>
            </div>
          )
        )
      )}

      {selectedEvent && (
        <EventDetail event={selectedEvent} onClose={() => setSelectedEvent(null)} />
      )}
    </div>
  );
}
