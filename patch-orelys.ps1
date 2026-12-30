$ErrorActionPreference = "Stop"

$Project = "C:\Users\Manassé BONGOU\Projects\SENTINEL-GITHUB-INTEGRATION\expert-v0.2.0"
$File = "$Project\frontend\index.html"
$Backup = "$Project\frontend\backups\orelys-20261229\index.html"

if (!(Test-Path $File) -or !(Test-Path $Backup)) {
    throw "Fichier ou sauvegarde introuvable."
}

if ((Get-FileHash $File).Hash -ne (Get-FileHash $Backup).Hash) {
    throw "Le fichier a changé depuis la sauvegarde. Arrêt."
}

$Text = [IO.File]::ReadAllText($File)
$Original = $Text

$Old = '<p class="muted">L’adresse est transmise à Have I Been Pwned. Une clé HIBP_API_KEY est nécessaire sur le serveur.</p>'
$New = '<p class="muted">Vérification des fuites d’adresse e-mail via Orelys. Aucune clé API n’est nécessaire.</p>'

if (!$Text.Contains($Old)) {
    throw "Ancien texte HIBP introuvable."
}

$Pattern = '(?s)async function sentinelCheckEmailBreach\(\)\s*\{.*?\n\}'

if ([regex]::Matches($Text, $Pattern).Count -ne 1) {
    throw "Fonction e-mail absente ou ambiguë."
}

$NewFunction = @'
async function sentinelCheckEmailBreach(){
  const input=$("ps-breach-email"),target=$("ps-email-result"),email=input.value.trim();
  if(!email){target.textContent="Saisis une adresse e-mail.";return;}
  input.value="";
  target.textContent="Vérification Orelys en cours...";
  try{
    const d=await api("/api/breach/email",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({email})});
    const breaches=Array.isArray(d.breaches)?d.breaches:[];
    const named=Number(d.count)||breaches.length;
    const hidden=Number(d.hidden)||0;
    if(!d.found && named===0 && hidden===0){
      target.textContent="Aucune compromission connue trouvée pour cette adresse.";
      return;
    }
    let html="<p><b>Résultat Orelys pour "+esc(d.email||email)+"</b></p>";
    html+="<p><b>"+named+"</b> fuite(s) nommée(s) - <b>"+hidden+"</b> fuite(s) masquée(s).</p>";
    if(hidden>0) html+="<p class='muted'>Certaines compromissions sont masquées car elles concernent des données sensibles.</p>";
    if(breaches.length){
      html+="<div class='scroll'><table><thead><tr><th>Incident</th><th>Date</th><th>Enregistrements</th><th>Données concernées</th></tr></thead><tbody>";
      html+=breaches.map(b=>"<tr><td>"+esc(b.name||b.id||"Incident non nommé")+"</td><td>"+esc(b.breach_date||"Non précisée")+"</td><td>"+esc(b.records??"Non précisé")+"</td><td>"+esc((Array.isArray(b.data_types)?b.data_types:[]).join(", ")||"Non précisé")+"</td></tr>").join("");
      html+="</tbody></table></div>";
    }
    target.innerHTML=html;
  }catch(e){target.textContent="Erreur Orelys : "+e.message;}
}
'@

$PasswordPattern = '(?s)async function sentinelCheckPasswordBreach\(\)\s*\{.*?\n\}'
$PasswordBefore = [regex]::Match($Text, $PasswordPattern).Value

if (!$PasswordBefore) {
    throw "Fonction HIBP mot de passe introuvable."
}

$Text = $Text.Replace($Old, $New)
$Text = [regex]::Replace($Text, $Pattern, [System.Text.RegularExpressions.MatchEvaluator]{ param($m) $NewFunction })

$PasswordAfter = [regex]::Match($Text, $PasswordPattern).Value
if ($PasswordBefore -ne $PasswordAfter) {
    throw "La fonction HIBP mot de passe a changé. Arrêt."
}

$BeforeCheck = [regex]::Replace($Original, $Pattern, "[EMAIL_FUNCTION]").Replace($Old, "[EMAIL_TEXT]")
$AfterCheck = [regex]::Replace($Text, $Pattern, "[EMAIL_FUNCTION]").Replace($New, "[EMAIL_TEXT]")

if ($BeforeCheck -ne $AfterCheck) {
    throw "Des changements inattendus sont détectés. Arrêt."
}

$Bytes = [IO.File]::ReadAllBytes($File)
$HasBOM = $Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191
$Encoding = New-Object System.Text.UTF8Encoding($HasBOM)

[IO.File]::WriteAllText($File, $Text, $Encoding)

Write-Host "PATCH ORELYS APPLIQUE" -ForegroundColor Green
Write-Host "Fonction HIBP mot de passe : INCHANGEE"
Write-Host "Autres zones : INCHANGEES"
Write-Host "Sauvegarde originale : CONSERVEE"