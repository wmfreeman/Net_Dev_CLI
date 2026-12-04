"""Macros (Palo Firewall Management option 9): CLI commands recorded on one firewall over SSH with
debug cli on, which makes PAN-OS print, for each command, its own parser reading of the line and the
XML it sends. That XML is replayed over the XML API on many firewalls, and the replies go to a CSV.
"""
