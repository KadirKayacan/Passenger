"""Passenger native site modules.

Every module is registered with the ``@site`` decorator and must only return a
registered / not-registered verdict when it observed an authoritative signal.
"""

from __future__ import annotations
