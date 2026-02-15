'use client';

import { useState } from 'react';
import { quickSearch, type LogEvent } from '@/lib/api';
import LogTable, { EventDetail } from '@/components/LogTable';

export default function SearchPage() {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<LogEvent[]>([]);
  const [count, setCount] = useState(0);
  const [queryTime, setQueryTime] = useState(0);
  const [loading, setLoading] = useState(false);
  const [searched, setSearched] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<LogEvent | null>(null);

  const handleSearch = async () => {
    if (!query.trim()) return;
    setLoading(true);
    setSearched(true);
    try {
      const res = await quickSearch(query);
      setResults(res.results);
      setCount(res.count);
      setQueryTime(res.query_time_ms);
    } catch {
      setResults([]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold">Search Logs</h2>
        <p className="text-sm text-aegis-muted">
          Full-text search across all ingested log data
        </p>
      </div>

      {/* Search Bar */}
      <div className="flex gap-3">
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
          placeholder="Search for IP addresses, usernames, commands, event types..."
          className="flex-1 bg-aegis-panel border border-aegis-border rounded-xl px-5 py-3 text-sm text-white placeholder:text-aegis-muted focus:outline-none focus:border-aegis-accent"
        />
        <button
          onClick={handleSearch}
          disabled={loading}
          className="px-6 py-3 bg-aegis-accent hover:bg-aegis-accent/80 text-white rounded-xl text-sm font-medium transition-colors disabled:opacity-50"
        >
          {loading ? 'Searching...' : 'Search'}
        </button>
      </div>

      {/* Quick Searches */}
      <div className="flex flex-wrap gap-2">
        <span className="text-xs text-aegis-muted">Quick:</span>
        {[
          'powershell',
          'failed login',
          'admin',
          'cmd.exe',
          'certutil',
          'service install',
          'scheduled task',
          'base64',
        ].map((term) => (
          <button
            key={term}
            onClick={() => { setQuery(term); }}
            className="text-xs px-2 py-1 bg-aegis-bg border border-aegis-border rounded hover:border-aegis-accent/50 text-aegis-muted hover:text-white transition-colors"
          >
            {term}
          </button>
        ))}
      </div>

      {/* Results */}
      {searched && (
        <div className="text-sm text-aegis-muted">
          {count} results in {queryTime.toFixed(1)}ms
        </div>
      )}

      {loading ? (
        <div className="flex justify-center py-12">
          <div className="w-8 h-8 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin" />
        </div>
      ) : (
        searched && <LogTable events={results} onEventClick={setSelectedEvent} />
      )}

      {selectedEvent && (
        <EventDetail event={selectedEvent} onClose={() => setSelectedEvent(null)} />
      )}
    </div>
  );
}
