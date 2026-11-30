[
  {
    alert = "GaojiOfficialMetricsUnavailable";
    expr = ''up{job="gaoji"} == 0'';
    "for" = "2m";
    labels.severity = "critical";
    annotations = {
      summary = "Gaoji QQ readiness metrics cannot be read";
      description = "A missing scrape is not evidence of a healthy QQ transport. Check the Bot process, HTTP listener and monitoring path.";
    };
  }
  {
    alert = "GaojiOfficialUnavailable";
    expr = ''gaoji_qq_official_healthy{job="gaoji"} == 0'';
    "for" = "2m";
    labels.severity = "critical";
    annotations = {
      summary = "Gaoji QQ transport is not ready";
      description = "The process may be active, but its account lease, gateway or sender is unavailable. Check /health/qq-official; do not force promotion or replay unknown deliveries.";
    };
  }
  {
    alert = "GaojiOfficialMessageGap";
    expr = ''gaoji_qq_official_message_gap{job="gaoji"} > 0'';
    "for" = "1m";
    labels.severity = "warning";
    annotations = {
      summary = "Gaoji reports a historical QQ message gap";
      description = "Current transport can be ready while messages from an earlier session gap remain missing. Important requests may need resending; restarting only clears the in-memory indicator, not the gap.";
    };
  }
  {
    alert = "GaojiDbReplicationSlotHoldsVacuum";
    expr = ''gaoji_db_replication_slot_xmin_age{job="gaoji"} > 1000000'';
    "for" = "30m";
    labels.severity = "warning";
    annotations = {
      summary = "A replication slot holds back vacuum on gaoji's database";
      description = "Dead rows cannot be removed anywhere in the database while a slot's xmin is this old, so tables bloat and queries slow down. Check pg_replication_slots on the primary and on the standby (an inactive leftover slot on the standby reaches the primary through hot_standby_feedback).";
    };
  }
  {
    alert = "GaojiDbTableBloat";
    expr = ''gaoji_db_dead_tuple_ratio{job="gaoji"} > 5 and gaoji_db_dead_tuples{job="gaoji"} > 10000'';
    "for" = "1h";
    labels.severity = "warning";
    annotations = {
      summary = "Gaoji table {{ $labels.table }} is bloated";
      description = "Dead rows outnumber live ones more than five to one. Look for what holds back vacuum (old slot xmin, long transactions) before vacuuming by hand.";
    };
  }
  {
    alert = "GaojiDbLongTransaction";
    expr = ''gaoji_db_longest_transaction_seconds{job="gaoji"} > 10'';
    "for" = "5m";
    labels.severity = "warning";
    annotations = {
      summary = "Gaoji keeps a database transaction or query open for over ten seconds";
      description = "Turn leases are renewed every four seconds and expire after twelve; long transactions crowd them out and turns get cancelled. Check pg_stat_activity for the query.";
    };
  }
  {
    alert = "GaojiTurnsDropped";
    expr = ''increase(gaoji_qq_official_turn_aborts_total{job="gaoji",outcome=~"notified|abandoned"}[15m]) > 0'';
    labels.severity = "warning";
    annotations = {
      summary = "Gaoji dropped a chat turn after losing its lease";
      description = "A turn lost its scope lease and could not be retried: the user got a 'please say it again' notice ({{ $labels.outcome }} = notified) or nothing (abandoned). Look for slow database work crowding out lease renewals.";
    };
  }
]
