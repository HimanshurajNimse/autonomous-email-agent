// Populate operator & compliance metadata on /privacy without cookies or tracking

async function loadLegalMeta() {
  try {
    const res = await fetch("/api/v1/legal/meta");
    if (!res.ok) return;
    const m = await res.json();

    const setText = (id, val) => {
      const el = document.getElementById(id);
      if (el && val !== undefined && val !== null) el.textContent = String(val);
    };

    setText("legal-effective-date", m.effective_date);
    setText("legal-operator-name", m.operator_name);
    setText("legal-jurisdiction", m.jurisdiction);
    setText("legal-min-age", m.min_user_age);
    setText("contact-operator", m.operator_name);
    setText("contact-address", m.operator_address);
    setText("contact-email", m.contact_email);
    setText("contact-grievance-email", m.grievance_email);

    const gEl = document.getElementById("contact-grievance");
    if (gEl) {
      gEl.textContent = `${m.grievance_officer} (${m.grievance_email})`;
    }

    const ramBadge = document.getElementById("badge-ram-mode");
    if (ramBadge) {
      ramBadge.textContent = m.ephemeral_ram_mode
        ? "RAM-Only Ephemeral Mode"
        : "Configured SQLite Mode";
    }
  } catch {}
}

loadLegalMeta();
