# Product admission is independent of the technical result and exit code.
# Hash checks compare local bytes with caller-provided pins. They cannot
# authenticate a publisher or establish that a vulnerable path is exercised.
include "scope";

def provenance:
  .environment.release as $r | .target as $t | .scanners.image as $img |
  (try ((($t.date|fromdateiso8601) - ($r.commit_date|fromdateiso8601)) / 86400 | floor) catch null) as $days |
  {ref:$t.ref, commit:$t.commit, commit_date:$r.commit_date,
   age_days:(if $days >= 0 then $days else null end),
   expected_commit:$r.expected_commit,
   source_verified:($t.commit != null and $r.expected_commit == $t.commit),
   source_archive_sha256:$r.source_archive_sha256,
   artifact_name:$r.artifact_name, artifact_sha256:$r.artifact_sha256,
   artifact_verified:($r.artifact_sha256 != null and $r.artifact_sha256 == $r.expected_artifact_sha256),
   image_verified:($img.archive_sha256 != null and $img.archive_sha256 == $r.expected_image_sha256),
   image_revision_match:(if $t.commit and $img.revision then $t.commit == $img.revision else null end)}
   + (if $r.image_file then {image_file:($r.image_file + {matches_artifact:($r.image_file.sha256==$r.artifact_sha256)})}
      else {} end);

def applicability:
  # One advisory may affect multiple packages and both the binary and image.
  [ .dependencies.vulns[]?, .image.findings[]? ] |
  group_by(.id | gsub("^\\s+|\\s+$";"") | ascii_upcase) |
  {advisories:length, unconfirmed:length,
   kev_coverage:([.[]|select(any(.[]; .kev!=null))]|length),
   epss_coverage:([.[]|select(any(.[]; .epss!=null))]|length),
   known_exploited:([.[]|select(any(.[]; .kev==true))]|length),
   high_epss:([.[]|select(any(.[]; .epss>=0.1))]|length),
   with_fix:([.[]|select(any(.[]; ((.fixed // "")|length)>0 or
     any(.occurrences[]?; .message|contains(" → "))))]|length)};

def assess($s;$lang):
  def tr($en;$ru): if $lang == "ru" then $ru else $en end;
  .assessment.trust.status as $trust |
  . as $m | .verdict as $v | .scanners.licenses as $license |
  .policy.profile as $profile | provenance as $p |
  (.scanners | ci_summary) as $ci | ($s | applicability) as $a |
  (if $p.age_days == null then "unknown" elif $p.age_days > 365 then "aging" else "recent" end) as $age |
  (if ($license | scope_complete | not) then "UNKNOWN"
   elif ($license.counts | del(.info) | add) > 0 then "REVIEW" else "CLEAR" end) as $lic |
  (any($s.trivy,$s.grype,$s.image; scope_complete) and
     any($s.syft,$s.trivy,$s.image; (.product_packages // .packages) > 0)) as $inventory |
  (any($s.antivirus,$s.virustotal; scope_complete)) as $av |
  ($s.virustotal.malicious > 0 or $s.antivirus.count > 0) as $alert |
  ($profile != "oss-assessment" and $ci.total > 0) as $pipeline |
  ($m.coverage.status != "complete" or ($v.status | IN("error","inconclusive"))) as $incomplete |
  (($p.source_verified|not) or ($p.artifact_sha256 != null and ($p.artifact_verified|not)) or
     ($s.image.archive_sha256 != null and ($p.image_verified|not))) as $missing_pin |
  (if $trust=="failed" or $v.status=="fail" or $a.known_exploited>0 or $p.image_revision_match==false then "BLOCK"
   elif $trust=="unavailable" or $incomplete or $missing_pin or ($inventory|not) or ($av|not) then "REVIEW"
   elif $v.status=="warn" or $v.total>0 or $age!="recent" or $pipeline or $s.virustotal.suspicious>0
      or $p.image_file.matches_artifact==false
     then "CONDITIONAL" else "ALLOW" end) as $decision |
  .assessment = {
    decision:$decision, provenance:$p, maintenance:$age, ci:$ci, applicability:$a,
    license:{decision:$lic,count:($license.count // 0)},
    reasons:[
      (if $trust=="failed" then tr("Publisher verification failed.";"Подтверждение издателя не прошло проверку.")
       elif $trust=="unavailable" then tr("Publisher verification could not be completed.";"Не удалось завершить проверку издателя.") else empty end),
      (if $p.image_revision_match==false then
        tr("The image revision differs from the checked commit.";"Ревизия образа отличается от проверенного коммита.") else empty end),
      (if $s.virustotal.malicious > 0 then
        ($s.virustotal | "\(.malicious)/\(.evaluated)") as $hits |
        tr("VirusTotal flagged the file in \($hits) engine results. The cause needs review.";
           "Срабатывания VirusTotal у \($hits) движков. Причину нужно проверить.") else empty end),
      (if $s.antivirus.count > 0 then tr("ClamAV reported a detection.";"ClamAV обнаружил совпадение с сигнатурой.") else empty end),
      (if $p.image_file.matches_artifact==false then tr("The standalone file and the copy in the image have different hashes.";
         "SHA-256 отдельного файла и файла в образе различаются.") else empty end),
      (if $a.known_exploited>0 then tr("Known exploitation reported for \($a.known_exploited) advisories.";
        "Для \($a.known_exploited) уязвимостей есть сведения об эксплуатации.") else empty end),
      (if $v.risk.trigger=="score_fail" or $v.risk.trigger=="score_warn" then $v.reasons[0]
       elif $v.status=="fail" and any($s.dependencies.vulns[]?; .severity=="critical") then
         ([$s.dependencies.vulns[] | select(.severity=="critical")] | length) as $n |
         tr("Critical dependency findings after deduplication · \($n)";
            "Критических находок в зависимостях после дедупликации — \($n).")
       elif $v.status=="fail" and ($alert|not) then tr("A product check reached its blocking threshold.";"Сработало блокирующее правило проверки продукта.") else empty end),
      (if $incomplete then tr("Some checks are incomplete.";"Для части проверок нет полного результата.") else empty end),
      (if $missing_pin then tr("Release identity is not fully verified.";"Происхождение проверяемой версии подтверждено не полностью.") else empty end),
      (if $inventory|not then tr("No usable dependency inventory and advisory check.";"Недостаточно данных о составе и проверке зависимостей.") else empty end),
      (if $av|not then tr("No completed antivirus check.";"Нет результата антивирусной проверки.") else empty end),
      (if $s.virustotal.suspicious>0 then tr("VirusTotal reported suspicious results.";"В VirusTotal есть подозрительные результаты.") else empty end),
      (if $decision=="CONDITIONAL" and $v.total>0 then tr("Product findings require review.";"Находки в продукте требуют проверки.") else empty end),
      (if $age=="aging" then tr("The release commit is over a year old (\($p.age_days) days).";
                                "Проверяемому коммиту больше года (\($p.age_days) дн.).")
       elif $age=="unknown" then tr("Commit age is unknown.";"Возраст коммита неизвестен.") else empty end),
      (if $pipeline then tr("This profile also requires review of pipeline findings.";"Выбранный профиль требует проверки замечаний к CI/CD.") else empty end),
      (if $decision=="ALLOW" then tr("The checked version meets the selected admission criteria.";"Проверенная версия соответствует выбранным условиям допуска.") else empty end)
    ],
    actions:[
      (if ($trust | IN("failed","unavailable")) then tr("Check the signed release evidence and the configured signer.";
        "Проверьте подпись релиза и заданные данные издателя.") else empty end),
      (if $decision=="BLOCK" then tr("Hold deployment until the blocking findings are resolved.";"Приостановите внедрение до разбора блокирующих находок.") else empty end),
      (if $alert or $s.virustotal.suspicious>0 then tr("Review the detections and publisher evidence for this exact digest.";
         "Сверьте срабатывания и подтверждения издателя для файла с этим SHA-256.") else empty end),
      (if $p.image_revision_match==false then tr("Use an image built for the selected commit.";"Выберите образ для проверенного коммита.") else empty end),
      (if $p.image_file.matches_artifact==false then tr("Review the two builds separately. The VirusTotal result applies only to the standalone file.";
         "Проверьте сборки по отдельности. Результат VirusTotal относится только к отдельному файлу.") else empty end),
      (if $a.advisories>0 then tr("Check affected features against your deployment and verify available fixes.";
        "Сопоставьте затронутые функции со своей конфигурацией и проверьте доступные исправления.") else empty end),
      (if $missing_pin then tr("Pin the source commit and hashes of any supplied files using trusted release records.";
        "Укажите проверенный коммит и контрольные суммы файлов из доверенного источника.") else empty end),
      (if $incomplete or ($inventory|not) or ($av|not) then tr("Complete missing checks and verify the package inventory.";
        "Завершите недостающие проверки и сверьте состав пакетов.") else empty end),
      (if $age!="recent" then tr("Check whether this version still receives security updates.";"Уточните, получает ли эта версия обновления безопасности.") else empty end),
      (if $pipeline then tr("Review the CI/CD section separately.";"Проверьте раздел CI/CD отдельно.") else empty end),
      (if $lic=="REVIEW" then tr("Review license terms for your usage.";"Уточните условия лицензий для вашего сценария.") else empty end),
      (if $decision=="CONDITIONAL" and $v.total>0 then tr("Document mitigations and repeat the assessment.";"Зафиксируйте меры снижения риска и повторите проверку.") else empty end),
      (if $decision=="ALLOW" then tr("Reassess after updates or changes to the deployment.";"Повторите оценку при обновлении или изменении конфигурации.") else empty end)
    ]
  };
