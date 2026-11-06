'use strict';
const quote=value=>"'"+String(value).replace(/'/g,"'\\''")+"'";
// The wrapper uses a persistent backup and a per-host flock. It never deletes an existing inbound.
function protectMutation(command,{port,autoPort=false,verifyPort=false}={}){
 if(port!==undefined&&(!Number.isInteger(port)||port<1||port>65535))throw Error('Invalid port');
 const b64=Buffer.from(command).toString('base64');
 const script=`set -Eeuo pipefail
umask 077
for tool in sqlite3 flock systemctl timeout ss; do command -v "$tool" >/dev/null || { echo "MISSING_TOOL=$tool"; exit 1; }; done
mapfile -t DATABASES < <(find /usr/local/x-ui /etc/x-ui -name x-ui.db 2>/dev/null | while IFS= read -r file; do [ -s "$file" ] && readlink -f "$file"; done | sort -u)
[ "\${#DATABASES[@]}" = 1 ] || { echo DATABASE_MISSING_OR_AMBIGUOUS; exit 1; }
DB="\${DATABASES[0]}"
mkdir -p /var/lib/earthran/backups
exec 9>/var/lib/earthran/panel.lock
flock -n 9 || { echo PANEL_BUSY; exit 1; }
${autoPort?`NODE_PORT=''
for attempt in $(seq 1 100); do
 CANDIDATE=$(shuf -i 10000-60000 -n 1)
 if [ "$(sqlite3 "$DB" "SELECT count(*) FROM inbounds WHERE port=$CANDIDATE;")" = 0 ] && [ -z "$(ss -H -lnut "sport = :$CANDIDATE")" ]; then NODE_PORT=$CANDIDATE; break; fi
done
[ -n "$NODE_PORT" ] || { echo NO_FREE_PORT; exit 1; }
export NODE_PORT`:port===undefined?'':`export NODE_PORT=${port}
[ "$(sqlite3 "$DB" "SELECT count(*) FROM inbounds WHERE port=${port};")" = 0 ] || { echo PORT_CONFLICT; exit 1; }
[ -z "$(ss -H -lnut "sport = :${port}")" ] || { echo PORT_IN_USE; exit 1; }`}
systemctl is-active --quiet x-ui || { echo PANEL_NOT_ACTIVE; exit 1; }
BACKUP=$(mktemp /var/lib/earthran/backups/panel-XXXXXXXX.db)
JOB=$(mktemp -d /var/lib/earthran/job-XXXXXXXX)
STOPPED=0
ARMED=0
SUCCESS=0
cleanup() {
 code=$?
 trap - EXIT HUP INT TERM
 set +e
 if [ "$SUCCESS" != 1 ]; then
  if [ "$ARMED" = 1 ]; then
   systemctl stop x-ui
   if sqlite3 "$BACKUP" ".backup '$DB'"; then echo ROLLBACK_OK; else echo "ROLLBACK_FAILED=$BACKUP"; fi
  fi
  if [ "$STOPPED" = 1 ]; then systemctl start x-ui; systemctl is-active --quiet x-ui || echo RECOVERY_SERVICE_FAILED; fi
 fi
 rm -f "$JOB/change.sh"
 rmdir "$JOB" 2>/dev/null
 exit "$code"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
STOPPED=1
systemctl stop x-ui
sqlite3 "$DB" ".backup '$BACKUP'"
[ "$(sqlite3 "$BACKUP" 'PRAGMA integrity_check;')" = ok ] || { echo BACKUP_INVALID; exit 1; }
echo "BACKUP=$BACKUP"
ARMED=1
export DB
printf '%s' '${b64}' | base64 -d > "$JOB/change.sh"
# Remote timeout survives a lost browser/SSH connection; the wrapper then performs recovery.
timeout --signal=TERM --kill-after=30s 900s bash -e "$JOB/change.sh"
[ "$(sqlite3 "$DB" 'PRAGMA integrity_check;')" = ok ] || { echo DB_INTEGRITY_FAILED; exit 1; }
systemctl restart x-ui
for i in $(seq 1 15); do systemctl is-active --quiet x-ui && break; sleep 2; done
systemctl is-active --quiet x-ui || { echo RESTART_FAILED; exit 1; }
${verifyPort?`for i in $(seq 1 15); do ss -H -lntp "sport = :$NODE_PORT" | grep -q xray && break; sleep 2; done
ss -H -lntp "sport = :$NODE_PORT" | grep -q xray || { echo NODE_NOT_LISTENING; exit 1; }`:""}
SUCCESS=1
echo RESTART_DONE
`;
 // Outer watchdog is longer than the child deadline, giving cleanup time to restore.
 return 'timeout --signal=TERM --kill-after=60s 1080s bash -c '+quote(script);
}
function nodeInsert(sql,port){
 const autoPort=port===0;
 if(!autoPort&&(!Number.isInteger(port)||port<1||port>65535))throw Error('Invalid port');
 const guardedSql="BEGIN IMMEDIATE;\nCREATE TEMP TRIGGER earthran_port_guard BEFORE INSERT ON inbounds WHEN EXISTS(SELECT 1 FROM inbounds WHERE port=NEW.port) BEGIN SELECT RAISE(ABORT,'PORT_CONFLICT'); END;\n"+sql+"\nCOMMIT;\n";
 const encoded=Buffer.from(guardedSql).toString('base64');
 return protectMutation(`sqlfile=$(mktemp /var/lib/earthran/insert-XXXXXXXX.sql)
trap 'rm -f "$sqlfile"' EXIT
printf 'CREATE TEMP TABLE earthran_port(port INTEGER); INSERT INTO earthran_port VALUES(%s);\\n' "$NODE_PORT" > "$sqlfile"
printf '%s' '${encoded}' | base64 -d >> "$sqlfile"
NEW_ID=$(sqlite3 -bail "$DB" < "$sqlfile")
case "$NEW_ID" in ''|*[!0-9]*) echo INSERT_ERR; exit 1;; esac
VERIFY=$(sqlite3 "$DB" "SELECT count(*) FROM inbounds WHERE id=$NEW_ID AND port=$NODE_PORT;")
[ "$VERIFY" = 1 ] || { echo VERIFY_FAILED; exit 1; }
echo "NODE_PORT=$NODE_PORT"
echo "NEW_ID=$NEW_ID"
echo "VERIFY=$VERIFY"`,autoPort?{autoPort:true,verifyPort:true}:{port,verifyPort:true});
}
module.exports={protectMutation,nodeInsert};
