#!/usr/bin/env python3
"""Security Guard - gemeinsamer Start: der Core plus beliebige Module, jeweils per Option zuschaltbar.

Beispiele:
  py Security_guard.py --dry-run                               nur der Core, nichts sperren
  py Security_guard.py --whitelist --geoip --db --dry-run      Core mit Whitelist, GeoIP und Datenbank
  py Security_guard.py --db --cloud-url                        URL und Schluessel aus SECURITY_GUARD_CLOUD_URL/_KEY
Jedes Modul laesst sich weiterhin auch einzeln starten (Security_guard_<modul>.py).
"""
import os, sqlite3, sys
import Security_guard_core as core


def main(argv=None):
    p = core.build_parser()
    m = p.add_argument_group("Module (ohne Angabe nach der Option gilt der Standard neben dem Skript)")
    m.add_argument("--whitelist", nargs="?", const=os.path.join(core.HERE, "whitelist.txt"), metavar="DATEI",
                   help="IPs und Netze aus der Datei nie zaehlen und nie sperren")
    m.add_argument("--geoip", action="store_true", help="Sperrmeldungen um Land, Provider und AS-Nummer ergaenzen")
    m.add_argument("--db", nargs="?", const=os.path.join(core.HERE, "security_guard.db"), metavar="DATEI",
                   help="jedes Ereignis in SQLite speichern (Datenquelle der Dashboards)")
    m.add_argument("--cloud-url", nargs="?", const=os.environ.get("SECURITY_GUARD_CLOUD_URL", ""), metavar="URL",
                   help="Ereignisse per HTTPS an ein Cloud-SIEM senden, Schluessel aus SECURITY_GUARD_CLOUD_KEY")
    args = p.parse_args(argv)

    # Module werden nur importiert, wenn sie gebraucht werden: GeoIP zuerst, damit DB und Cloud die Herkunft schon sehen
    ignore, listener = (lambda ip: False), None
    if args.whitelist:
        from Security_guard_whitelist import Whitelist
        ignore = Whitelist(args.whitelist)
    if args.geoip:
        from Security_guard_geoip import GeoIP
        core.log.addFilter(GeoIP())
    if args.db:
        from Security_guard_sqlite import Database
        try:
            core.log.addHandler(Database(args.db))
        except sqlite3.Error as e:
            p.error(f"Datenbank '{args.db}' nicht nutzbar: {e}")
    if args.cloud_url is not None:
        import Security_guard_cloud as cloud
        if not args.cloud_url:
            p.error(f"keine Cloud-URL: --cloud-url URL angeben oder {cloud.URL_ENV} setzen")
        try:
            listener = cloud.attach(args.cloud_url, os.environ.get(cloud.KEY_ENV))
        except ValueError as e:
            p.error(str(e))
    try:
        return core.run(args, ignore=ignore)
    finally:
        if listener:
            listener.stop()  # wartende Ereignisse noch zustellen


if __name__ == "__main__":
    sys.exit(main())
