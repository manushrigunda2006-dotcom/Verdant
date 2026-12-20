"""Printable, styled HTML Technical Erasure Certificate generator."""

from __future__ import annotations

import html
from typing import Any


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def render_certificate_html(cert: dict[str, Any]) -> str:
    """Render a clean, print-to-PDF ready HTML Technical Erasure Record."""
    ver = cert.get("verification_result") or {}
    passed = bool(ver.get("passed"))
    actions = cert.get("actions_summary") or []
    limitations = cert.get("limitations") or []
    categories = cert.get("categories_erased_or_anonymized") or []

    action_rows = "\n".join(
        f"""
        <tr>
          <td><strong>{_esc(a.get('location_label'))}</strong></td>
          <td>{_esc(str(a.get('action_type', '')).replace('_', ' '))}</td>
          <td style="text-align:center">{_esc(a.get('records_affected', 0))}</td>
          <td><span class="status status-{_esc(a.get('status', 'completed'))}">{_esc(a.get('status', ''))}</span></td>
          <td class="muted">{_esc(a.get('notes', ''))}</td>
        </tr>"""
        for a in actions
    )

    cat_chips = "".join(f'<span class="chip">{_esc(c.replace("_", " "))}</span>' for c in categories) or '<span class="muted">None recorded</span>'
    lim_items = "\n".join(
        f"<li><strong>{_esc(l.get('area'))}:</strong> {_esc(l.get('reason'))}</li>"
        for l in limitations
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>VERDANT Erasure Certificate — {_esc(cert.get('certificate_id'))}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700&display=swap" rel="stylesheet" />
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 32px 18px;
      background: #E9DFC9;
      color: #30362D;
      font-family: 'DM Sans', system-ui, -apple-system, 'Segoe UI', sans-serif;
      line-height: 1.5;
    }}
    .toolbar {{
      max-width: 860px;
      margin: 0 auto 16px;
      display: flex;
      justify-content: flex-end;
      gap: 10px;
    }}
    .btn {{
      border: 1px solid #C9C1AD;
      background: #F7F3E9;
      color: #30362D;
      padding: 9px 16px;
      border-radius: 8px;
      font-family: inherit;
      font-size: 13.5px;
      font-weight: 500;
      cursor: pointer;
    }}
    .btn-primary {{
      background: #344936;
      color: #F7F3E9;
      border-color: #344936;
    }}
    .cert {{
      max-width: 860px;
      margin: 0 auto;
      background: #F7F3E9;
      border: 2px solid #344936;
      border-radius: 16px;
      padding: 38px 42px;
      box-shadow: 0 10px 28px rgba(48, 54, 45, 0.08);
    }}
    .cert-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 2px solid #DED8C9;
    }}
    .brand {{
      display: flex;
      align-items: center;
      gap: 14px;
    }}
    .brand-icon {{
      width: 52px;
      height: 52px;
      border-radius: 12px;
      background: #344936;
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 22px;
      letter-spacing: 0.04em;
      color: #344936;
    }}
    .brand p {{
      margin: 2px 0 0;
      font-size: 13px;
      color: #686C61;
    }}
    .verify-stamp {{
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 8px 14px;
      border-radius: 999px;
      font-size: 13px;
      font-weight: 600;
      background: {"#DCE8D0" if passed else "#F3E6CE"};
      color: {"#344936" if passed else "#8A5B19"};
      border: 1px solid {"#9CB585" if passed else "#DEC089"};
      white-space: nowrap;
    }}
    .cert-title {{
      margin: 24px 0 6px;
      font-size: 24px;
      font-weight: 600;
      color: #344936;
    }}
    .notice {{
      background: #F3E6CE;
      border: 1px solid #E3CAA0;
      color: #6E4915;
      padding: 10px 14px;
      border-radius: 8px;
      font-size: 12.5px;
      margin: 14px 0 22px;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }}
    .meta-box {{
      background: #FFFDF8;
      border: 1px solid #DED8C9;
      border-radius: 8px;
      padding: 10px 14px;
    }}
    .meta-label {{
      font-size: 11.5px;
      color: #77796F;
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }}
    .meta-val {{
      margin-top: 3px;
      font-size: 14px;
      font-weight: 600;
      word-break: break-all;
    }}
    .mono {{
      font-family: ui-monospace, 'Cascadia Mono', Consolas, monospace;
    }}
    h2 {{
      margin: 24px 0 10px;
      font-size: 15.5px;
      color: #344936;
      border-bottom: 1px solid #DED8C9;
      padding-bottom: 6px;
    }}
    .chips {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .chip {{
      font-size: 12px;
      padding: 3px 9px;
      border-radius: 6px;
      background: #DCE8D0;
      color: #344936;
      font-weight: 500;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 12.5px;
      background: #FFFDF8;
      border: 1px solid #DED8C9;
      border-radius: 8px;
      overflow: hidden;
    }}
    th {{
      text-align: left;
      padding: 9px 10px;
      background: #F1EBD9;
      color: #55594E;
      border-bottom: 1px solid #DED8C9;
      font-weight: 600;
    }}
    td {{
      padding: 9px 10px;
      border-bottom: 1px solid #EAE3D2;
      vertical-align: top;
    }}
    tr:last-child td {{ border-bottom: none; }}
    .status {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      text-transform: capitalize;
    }}
    .status-completed {{ background: #DCE8D0; color: #344936; }}
    .status-retained {{ background: #DFE9EB; color: #355059; }}
    .status-failed {{ background: #F2DBD7; color: #9E433B; }}
    .muted {{ color: #686C61; }}
    .summary-box {{
      background: {"#DCE8D0" if passed else "#F3E6CE"};
      border: 1px solid {"#B5CA9F" if passed else "#E3CAA0"};
      color: #30362D;
      border-radius: 8px;
      padding: 12px 15px;
      font-size: 13.5px;
    }}
    ul {{
      margin: 0;
      padding-left: 18px;
      font-size: 12.5px;
      color: #55594E;
    }}
    li {{ margin-bottom: 6px; }}
    .footer {{
      margin-top: 28px;
      padding-top: 16px;
      border-top: 1px solid #DED8C9;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      font-size: 11.5px;
      color: #77796F;
    }}
    @media print {{
      body {{ background: #FFFFFF; padding: 0; }}
      .toolbar {{ display: none; }}
      .cert {{ box-shadow: none; border-radius: 0; border: 2px solid #344936; padding: 26px 28px; }}
    }}
    @media (max-width: 640px) {{
      .cert {{ padding: 22px 18px; }}
      .cert-head {{ flex-direction: column; align-items: flex-start; }}
      .meta-grid {{ grid-template-columns: 1fr; }}
    }}
  </style>
</head>
<body>
  <div class="toolbar">
    <button class="btn btn-primary" onclick="window.print()">Print / Save as PDF</button>
    <button class="btn" onclick="window.close()">Close</button>
  </div>

  <article class="cert">
    <header class="cert-head">
      <div class="brand">
        <div class="brand-icon">
          <svg width="30" height="30" viewBox="0 0 40 40" fill="none">
            <path d="M20 3.5L6.5 9.2v10.1c0 8.5 5.7 15.6 13.5 17.7 7.8-2.1 13.5-9.2 13.5-17.7V9.2L20 3.5z" fill="#78945B" fill-opacity="0.28" stroke="#DCE8D0" stroke-width="2" stroke-linejoin="round"/>
            <path d="M26.5 13.2c-6.8.2-11.2 4.1-11.9 10.6 5.9-.5 10.2-3.9 11.9-10.6z" fill="#DCE8D0"/>
            <path d="M13.6 26.8c2.6-3.7 6.3-6.9 11.4-9.8" stroke="#344936" stroke-width="1.8" stroke-linecap="round"/>
          </svg>
        </div>
        <div>
          <h1>VERDANT</h1>
          <p>Privacy Governance Platform &middot; Your Data. Your Choice. Your Control.</p>
        </div>
      </div>
      <div class="verify-stamp">{"&#10003; Verified Complete" if passed else "&#9888; Review Required"}</div>
    </header>

    <h1 class="cert-title">Technical Erasure Record</h1>
    <div class="notice">
      <strong>Important classification:</strong> {_esc(cert.get('document_type', 'Technical Erasure Record (NOT a legal compliance certification)'))}.
      {_esc(cert.get('disclaimer', ''))}
    </div>

    <div class="meta-grid">
      <div class="meta-box">
        <div class="meta-label">Certificate ID</div>
        <div class="meta-val mono">{_esc(cert.get('certificate_id'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Erasure Request Reference</div>
        <div class="meta-val mono">{_esc(cert.get('request_ref'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">User Reference</div>
        <div class="meta-val mono">{_esc(cert.get('user_reference'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Executed By</div>
        <div class="meta-val">{_esc(cert.get('executed_by'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Request Date (UTC)</div>
        <div class="meta-val">{_esc(cert.get('requested_at'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Completion Date (UTC)</div>
        <div class="meta-val">{_esc(cert.get('completed_at'))}</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Storage Locations Inspected</div>
        <div class="meta-val">{_esc(cert.get('storage_locations_inspected', len(actions)))} managed locations</div>
      </div>
      <div class="meta-box">
        <div class="meta-label">Identifier Verification Fingerprint</div>
        <div class="meta-val mono">{_esc(cert.get('identifier_verification_fingerprint'))}</div>
      </div>
    </div>

    <h2>Verification Result</h2>
    <div class="summary-box">
      <strong>{_esc(ver.get('summary', 'Verification status unavailable'))}</strong>
      <div class="muted" style="font-size:12px;margin-top:4px">
        Verified at: {_esc(ver.get('verified_at', cert.get('completed_at')))} &middot;
        Remaining modifiable PII records: {_esc(ver.get('remaining_modifiable_pii_records', 0))}
      </div>
    </div>

    <h2>Data Categories Erased or Anonymised</h2>
    <div class="chips">{cat_chips}</div>

    <h2>Storage Locations Inspected ({len(actions)})</h2>
    <table>
      <thead>
        <tr>
          <th>Storage Location</th>
          <th>Action Taken</th>
          <th style="text-align:center">Records</th>
          <th>Status</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody>
        {action_rows}
      </tbody>
    </table>

    <h2>Known Limitations &amp; Retained Records</h2>
    <ul>
      {lim_items}
    </ul>

    <footer class="footer">
      <span>Generated by VERDANT Privacy Governance Platform</span>
      <span>Operational evidence only &mdash; not legal advice or compliance certification</span>
    </footer>
  </article>
</body>
</html>
"""
