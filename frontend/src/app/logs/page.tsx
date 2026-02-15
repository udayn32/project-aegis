'use client';

import { useEffect, useState, useCallback } from 'react';
import { searchEvents, getEventClasses, type LogEvent, type SearchParams } from '@/lib/api';
import LogTable, { EventDetail } from '@/components/LogTable';

export default function LogsPage() {
  const [events, setEvents] = useState<LogEvent[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [queryTime, setQueryTime] = useState(0);
  const [loading, setLoading] = useState(false);
  const [selectedEvent, setSelectedEvent] = useState<LogEvent | null>(null);
  const [eventClasses, setEventClasses] = useState<{ event_class: string; count: number }[]>([]);

  const [filters, setFilters] = useState<SearchParams>({
    limit: 100,
    offset: 0,
  });

  const loadEvents = useCallback(async () => {
    setLoading(true);
    try {
      const res = await searchEvents(filters);
      setEvents(res.events);
      setTotalCount(res.total_count);
      setQueryTime(res.query_time_ms);
    } catch {
      setEvents([]);
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => { loadEvents(); }, [loadEvents]);

  useEffect(() => {
    getEventClasses()
      .then((data) => setEventClasses(data.classes))
      .catch(() => {});
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-xl font-bold">Log Explorer</h2>
          <p className="text-sm text-aegis-muted">
            {totalCount.toLocaleString()} events • Query: {queryTime.toFixed(1)}ms
          </p>
        </div>
      </div>

      {/* Filters */}
      <div className="bg-aegis-panel border border-aegis-border rounded-xl p-4">
        <div className="flex flex-wrap gap-3">
          <select
            className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
            onChange={(e) => setFilters((f) => ({ ...f, event_class: e.target.value || undefined, offset: 0 }))}
          >
            <option value="">All Classes</option>
            {eventClasses.map((ec) => (
              <option key={ec.event_class} value={ec.event_class}>
                {ec.event_class} ({ec.count})
              </option>
            ))}
          </select>

          <select
            className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
            onChange={(e) => setFilters((f) => ({ ...f, severity_min: Number(e.target.value), offset: 0 }))}
          >
            <option value="0">All Severities</option>
            <option value="1">Low+</option>
            <option value="2">Medium+</option>
            <option value="3">High+</option>
            <option value="4">Critical</option>
          </select>

          <input
            type="text"
            placeholder="Filter by user..."
            className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
            onChange={(e) => setFilters((f) => ({ ...f, user_name: e.target.value || undefined }))}
          />

          <input
            type="text"
            placeholder="Filter by IP..."
            className="bg-aegis-bg border border-aegis-border rounded-lg px-3 py-2 text-sm text-white"
            onChange={(e) => setFilters((f) => ({ ...f, src_ip: e.target.value || undefined }))}
          />

          <button
            onClick={loadEvents}
            className="px-4 py-2 bg-aegis-accent hover:bg-aegis-accent/80 text-white rounded-lg text-sm font-medium transition-colors"
          >
            Apply Filters
          </button>
        </div>
      </div>

      {/* Log Table */}
      {loading ? (
        <div className="flex justify-center py-12">
          <div className="w-8 h-8 border-2 border-aegis-accent border-t-transparent rounded-full animate-spin" />
        </div>
      ) : (
        <LogTable events={events} onEventClick={setSelectedEvent} />
      )}

      {/* Pagination */}
      {totalCount > (filters.limit || 100) && (
        <div className="flex items-center justify-between">
          <p className="text-sm text-aegis-muted">
            Showing {(filters.offset || 0) + 1} - {Math.min((filters.offset || 0) + (filters.limit || 100), totalCount)} of {totalCount}
          </p>
          <div className="flex gap-2">
            <button
              disabled={(filters.offset || 0) === 0}
              onClick={() => setFilters((f) => ({ ...f, offset: Math.max(0, (f.offset || 0) - (f.limit || 100)) }))}
              className="px-3 py-1.5 bg-aegis-bg text-sm rounded-lg hover:bg-aegis-accent/20 disabled:opacity-30"
            >
              ← Previous
            </button>
            <button
              disabled={(filters.offset || 0) + (filters.limit || 100) >= totalCount}
              onClick={() => setFilters((f) => ({ ...f, offset: (f.offset || 0) + (f.limit || 100) }))}
              className="px-3 py-1.5 bg-aegis-bg text-sm rounded-lg hover:bg-aegis-accent/20 disabled:opacity-30"
            >
              Next →
            </button>
          </div>
        </div>
      )}

      {/* Event Detail Modal */}
      {selectedEvent && (
        <EventDetail event={selectedEvent} onClose={() => setSelectedEvent(null)} />
      )}
    </div>
  );
}
