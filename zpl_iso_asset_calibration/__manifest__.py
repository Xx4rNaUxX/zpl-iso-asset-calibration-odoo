# -*- coding: utf-8 -*-
{
    "name": "Direct Zebra ZPL II Thermal Asset Labels & ISO 9001 Calibration",
    "summary": "Generate native 203/300 DPI Zebra ZPL II QR & Code-128 thermal labels and track ISO 9001 calibration & warranty compliance on Maintenance Equipment.",
    "version": "18.0.1.0.0",
    "category": "Manufacturing/Maintenance",
    "author": "Paya Industrial Cloud",
    "website": "https://apps.zollbpm.com/support",
    "support": "support@zollbpm.com",
    "license": "OPL-1",
    "price": 59.00,
    "currency": "EUR",
    "depends": ["base", "maintenance"],
    "data": [
        "security/ir.model.access.csv",
        "views/maintenance_equipment_zpl_views.xml",
    ],
    "images": ["static/description/banner.png"],
    "installable": True,
    "application": False,
    "auto_install": False,
}
