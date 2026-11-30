# -*- coding: utf-8 -*-
from __future__ import annotations

import base64
import hashlib
from datetime import date, timedelta

from odoo import api, fields, models
from odoo.exceptions import UserError


def zpl_hex_escape(raw_text: str | None, max_len: int = 40) -> str:
    """Escapes control characters (^, ~, _) and non-ASCII bytes for safe Zebra ^FH^FD blocks."""
    clean = " ".join(str(raw_text or "").splitlines()).strip()[:max_len]
    out: list[str] = []
    for ch in clean:
        code = ord(ch)
        if code in (0x5E, 0x7E, 0x5F) or code < 32 or code > 126:
            if code <= 255:
                out.append(f"_{code:02X}")
            else:
                out.append("?")
        else:
            out.append(ch)
    return "".join(out)


def compile_industrial_zpl(
    asset_tag: str,
    equipment_name: str,
    serial_no: str,
    next_cal_str: str,
    warranty_end_str: str,
    cert_ref: str,
    status_code: str,
    audit_hash: str,
    dpi: int = 203,
    label_size: str = "57x32",
) -> str:
    """Deterministic Zebra ZPL II generator (zero external APIs, 203/300 DPI)."""
    dpmm = 12 if int(dpi) == 300 else 8
    dims = {"50x25": (50, 25), "57x32": (57, 32), "100x50": (100, 50)}.get(label_size, (57, 32))
    pw, ll = dims[0] * dpmm, dims[1] * dpmm

    def s(mm: float) -> int:
        return round(mm * dpmm)

    tag = zpl_hex_escape(asset_tag or "AST-0001", 24)
    model = zpl_hex_escape(equipment_name or "Equipment", 32)
    sn = zpl_hex_escape(serial_no or "N/A", 26)
    cal = zpl_hex_escape(next_cal_str or "N/A", 14)
    war = zpl_hex_escape(warranty_end_str or "N/A", 14)
    cert = zpl_hex_escape(cert_ref or audit_hash, 18)
    qr_data = zpl_hex_escape(f"TAG:{asset_tag}|SN:{serial_no}|CAL:{next_cal_str}|SHA:{audit_hash}", 110)

    f_title = s(3.2)
    f_body = s(2.3)
    f_small = s(1.9)
    qr_mag = (6 if dpmm == 12 else 4) if label_size == "100x50" else (4 if dpmm == 12 else 3)

    if label_size == "100x50":
        bc_h = s(9.5)
        return "\n".join(
            [
                "^XA",
                "^CI28",
                f"^PW{pw}",
                f"^LL{ll}",
                "^LH0,0",
                f"^FO{s(3)},{s(2.5)}^GB{pw - s(6)},{ll - s(5)},2^FS",
                f"^FO{s(5)},{s(4.5)}^A0N,{f_title},{f_title}^FH^FDASSET: {tag}^FS",
                f"^FO{s(5)},{s(9.2)}^A0N,{f_body},{f_body}^FH^FDEQUIP: {model}^FS",
                f"^FO{s(5)},{s(13.2)}^A0N,{f_body},{f_body}^FH^FDS/N: {sn}^FS",
                f"^FO{s(5)},{s(17.5)}^A0N,{f_body},{f_body}^FH^FDNEXT ISO CAL: {cal}   WARRANTY: {war}^FS",
                f"^FO{s(5)},{s(21.5)}^A0N,{f_small},{f_small}^FH^FDCERT: {cert} [{status_code.upper()}]^FS",
                f"^FO{s(5)},{s(26.5)}^BY{3 if dpmm == 12 else 2},2,{bc_h}^BCN,{bc_h},Y,N,N^FH^FD{tag}^FS",
                f"^FO{pw - s(26)},{s(5)}^BQN,2,{qr_mag}^FH^FDQA,{qr_data}^FS",
                "^XZ",
            ]
        )

    qr_x = pw - s(16.5)
    bottom_line = (
        f"^FO{s(3)},{s(21.2)}^BY{2 if dpmm == 12 else 1},2,{s(5.5)}^BCN,{s(5.5)},N,N,N^FH^FD{tag}^FS"
        if label_size == "57x32"
        else f"^FO{s(3)},{s(20.6)}^A0N,{f_small},{f_small}^FH^FD#{audit_hash[:8]}^FS"
    )
    return "\n".join(
        [
            "^XA",
            "^CI28",
            f"^PW{pw}",
            f"^LL{ll}",
            "^LH0,0",
            f"^FO{s(1.5)},{s(1.5)}^GB{pw - s(3)},{ll - s(3)},2^FS",
            f"^FO{s(3)},{s(3)}^A0N,{f_title},{f_title}^FH^FD{tag}^FS",
            f"^FO{s(3)},{s(7.2)}^A0N,{f_small},{f_small}^FH^FD{model[:22]}^FS",
            f"^FO{s(3)},{s(10.5)}^A0N,{f_small},{f_small}^FH^FDSN: {sn[:20]}^FS",
            f"^FO{s(3)},{s(14.0)}^A0N,{f_small},{f_small}^FH^FDCAL: {cal}^FS",
            f"^FO{s(3)},{s(17.3)}^A0N,{f_small},{f_small}^FH^FDWAR: {war}^FS",
            bottom_line,
            f"^FO{qr_x},{s(2.8)}^BQN,2,{qr_mag}^FH^FDQA,{qr_data}^FS",
            "^XZ",
        ]
    )


class MaintenanceEquipmentZpl(models.Model):
    _inherit = "maintenance.equipment"

    x_asset_tag = fields.Char(
        string="Physical Asset Tag",
        copy=False,
        help="Unique barcode identifier printed on Zebra ZPL II asset labels.",
    )
    x_last_calibration_date = fields.Date(string="Last ISO 9001 Calibration")
    x_calibration_interval_days = fields.Integer(
        string="Calibration Cycle (Days)",
        default=365,
    )
    x_next_calibration_date = fields.Date(
        string="Next ISO Calibration Due",
        compute="_compute_iso_compliance",
        store=True,
    )
    x_certificate_ref = fields.Char(string="ISO Calibration Certificate Ref")
    x_compliance_status = fields.Selection(
        selection=[
            ("compliant", "ISO Compliant"),
            ("due_soon", "Due <= 30 Days"),
            ("expired", "Expired / Non-Compliant"),
            ("untracked", "Untracked"),
        ],
        string="ISO 9001 & Warranty Status",
        compute="_compute_iso_compliance",
        store=True,
    )
    x_label_size = fields.Selection(
        selection=[
            ("57x32", "57 x 32 mm (Standard Industrial Asset Tag)"),
            ("50x25", "50 x 25 mm (Compact IT / Lab Label)"),
            ("100x50", "100 x 50 mm (Master Rack / Pallet Plate)"),
        ],
        string="Zebra Label Format",
        default="57x32",
        required=True,
    )
    x_label_dpi = fields.Selection(
        selection=[
            ("203", "203 DPI (8 dots/mm — Zebra ZD421 / GK420)"),
            ("300", "300 DPI (12 dots/mm — High-Precision)"),
        ],
        string="Printer Resolution",
        default="203",
        required=True,
    )
    x_audit_sha256 = fields.Char(
        string="Audit SHA-256 Seal",
        compute="_compute_iso_compliance",
        store=True,
    )
    x_zpl_preview = fields.Text(
        string="Generated Zebra ZPL II Code",
        compute="_compute_zpl_preview",
    )

    @api.depends(
        "x_asset_tag",
        "serial_no",
        "warranty_date",
        "x_last_calibration_date",
        "x_calibration_interval_days",
        "x_certificate_ref",
    )
    def _compute_iso_compliance(self) -> None:
        today = fields.Date.context_today(self)
        for rec in self:
            next_cal: date | bool = False
            if rec.x_last_calibration_date and (rec.x_calibration_interval_days or 0) > 0:
                next_cal = rec.x_last_calibration_date + timedelta(days=int(rec.x_calibration_interval_days))
            rec.x_next_calibration_date = next_cal

            statuses: list[str] = []
            for target_dt in (next_cal, rec.warranty_date):
                if target_dt:
                    delta_days = (target_dt - today).days
                    if delta_days < 0:
                        statuses.append("expired")
                    elif delta_days <= 30:
                        statuses.append("due_soon")
                    else:
                        statuses.append("compliant")

            if "expired" in statuses:
                rec.x_compliance_status = "expired"
            elif "due_soon" in statuses:
                rec.x_compliance_status = "due_soon"
            elif "compliant" in statuses:
                rec.x_compliance_status = "compliant"
            else:
                rec.x_compliance_status = "untracked"

            raw_seal = "|".join(
                [
                    str(rec.id or 0),
                    str(rec.x_asset_tag or ""),
                    str(rec.serial_no or ""),
                    str(next_cal or ""),
                    str(rec.warranty_date or ""),
                    str(rec.x_certificate_ref or ""),
                ]
            )
            rec.x_audit_sha256 = hashlib.sha256(raw_seal.encode("utf-8")).hexdigest()[:12].upper()

    @api.depends(
        "name",
        "x_asset_tag",
        "serial_no",
        "warranty_date",
        "x_next_calibration_date",
        "x_certificate_ref",
        "x_compliance_status",
        "x_audit_sha256",
        "x_label_size",
        "x_label_dpi",
    )
    def _compute_zpl_preview(self) -> None:
        for rec in self:
            tag = rec.x_asset_tag or (f"EQ-{rec.id:04d}" if rec.id else "EQ-NEW")
            rec.x_zpl_preview = compile_industrial_zpl(
                asset_tag=tag,
                equipment_name=rec.name or "Equipment",
                serial_no=rec.serial_no or "",
                next_cal_str=str(rec.x_next_calibration_date or "N/A"),
                warranty_end_str=str(rec.warranty_date or "N/A"),
                cert_ref=rec.x_certificate_ref or "",
                status_code=rec.x_compliance_status or "untracked",
                audit_hash=rec.x_audit_sha256 or "000000000000",
                dpi=int(rec.x_label_dpi or "203"),
                label_size=rec.x_label_size or "57x32",
            )

    def action_download_zpl_label(self) -> dict:
        if not self:
            raise UserError("Select at least one equipment record to generate ZPL II labels.")
        zpl_blocks = [rec.x_zpl_preview for rec in self if rec.x_zpl_preview]
        combined_zpl = "\n\n".join(zpl_blocks)
        filename = (
            f"{(self[0].x_asset_tag or 'equipment').lower()}_{self[0].x_label_size}_{self[0].x_label_dpi}dpi.zpl"
            if len(self) == 1
            else f"batch_{len(self)}_zebra_asset_labels.zpl"
        )
        att = self.env["ir.attachment"].create(
            {
                "name": filename,
                "type": "binary",
                "datas": base64.b64encode(combined_zpl.encode("utf-8")),
                "mimetype": "application/octet-stream",
            }
        )
        return {
            "type": "ir.actions.act_url",
            "url": f"/web/content/{att.id}?download=true",
            "target": "self",
        }
