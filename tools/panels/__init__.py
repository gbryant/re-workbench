#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""panels - the workbench's feature panels, each a peer on the shared AppState.

A panel module exposes:
  build(dpg, app)   create its dockable window(s) with fixed ids; subscribe to app events.
  drain()           (optional) called every frame from the shell loop - drain the panel's
                    Runner(s), do per-frame work (e.g. debounced sync); return True if the
                    shared log changed.

The shell (workbench.py) imports registered() to get the ordered panel list, calls build()
on each, and drains any that expose drain(). Panels never import the shell: they act through
`app` (state + bound helpers app.log / app.need_proj / app.reload_names / app.selected_model)
and the shared _gui helpers.

Fixed-id window blocks (keep the saved-layout .ini keys stable as panels grow):
  core 50000-50009, Labeling 50010-50019, Ask 50020-50029, Console 50030-50039,
  Patches 50040-50049, Find 50050-50059, Endpoints 50060-50069, Utilities 50070-50079,
  Matrix 50080-50089, Protections 50090-50099.
"""
from . import labeling, ask, console, patches, find, endpoints, utilities, matrix, protections


def registered():
    """The panels to build, in dock order."""
    return [labeling, ask, console, patches, find, endpoints, utilities, matrix, protections]
