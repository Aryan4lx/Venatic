// Binary Windows Event Log (.evtx) connector. Reuses the JSON event mapping:
// each record is rebuilt into the Windows event JSON shape (System + EventData)
// and stored as compact JSON in raw_line.
import { readResolvedEvents, type ResolvedEvent } from '@ts-evtx/core';
import { isMapped, mapJsonRecord, type JsonReadResult } from './jsonlogs.js';
import type { EventRow } from './store.js';

export function mapEvtxEvent(ev: ResolvedEvent): EventRow {
  const eventData: Record<string, string> = {};
  let i = 0;
  for (const item of ev.data?.items ?? []) {
    eventData[item.name || `Data${++i}`] = item.value;
  }
  return mapJsonRecord({
    Event: {
      System: {
        Provider: { Name: ev.provider?.name ?? null },
        EventID: ev.eventId ?? null,
        Level: ev.level ?? null,
        TimeCreated: { SystemTime: ev.timestamp ?? null },
        Channel: ev.channel ?? null,
        Computer: ev.computer ?? null,
        Execution: ev.core?.execution ?? null,
        Security: ev.core?.security ?? null,
      },
      EventData: eventData,
    },
  });
}

export async function readEvtxEvents(file: string, onEvent: (e: EventRow) => void): Promise<JsonReadResult> {
  const res: JsonReadResult = { rows: 0, mapped: 0, rawOnly: 0, skipped: 0 };
  for await (const ev of readResolvedEvents(file, {
    includeDataItems: 'full',
    includeDiagnostics: 'none',
    messageStrategy: 'none',
  })) {
    if (!ev || (ev.eventId === undefined && !(ev.data?.items?.length ?? 0))) {
      res.skipped++;
      continue;
    }
    const row = mapEvtxEvent(ev);
    if (isMapped(row)) res.mapped++;
    else res.rawOnly++;
    res.rows++;
    onEvent(row);
  }
  return res;
}
