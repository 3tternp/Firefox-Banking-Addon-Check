<#
.SYNOPSIS
  Read-only check for the malicious Firefox add-ons that posed as Banco do Brasil "diagnostic" tools
  (Socket, 14 Dec 2026), plus general signs of a banking add-on of the same kind.

.DESCRIPTION
  Vairav Technology Security advisory VTS-SA-2026-1216-FIREFOXBANKING.

  HOST MODE (default; Windows, Linux or macOS; run as Administrator / root to see every user):
    - Finds every Firefox profile of every user (also LibreWolf, Waterfox and Floorp profiles, profiles.ini
      custom paths, snap and flatpak installs) and reads extensions.json and prefs.js.
    - CRITICAL: any of the 20 published add-on IDs (19 live listings + 1 Mozilla-blocked sibling); any add-on ID
      under the bank's domain (@bb.com.br); any add-on ID under a domain used by the campaign; an add-on package
      (.xpi) whose SHA-256 is one of the 89 published versions; any of the 53 C2 API hosts or 54 campaign domains
      inside an add-on package; the same IDs in enterprise policies or sideload folders.
    - HIGH: add-on blocked by Mozilla's blocklist; add-on allowed by the user to run on quarantined
      (protected banking) domains; quarantined-domains protection switched off; published add-on names on an
      unknown ID (including the BB/PJ-branded names the installed add-ons show, such as "Gestor BB PJ");
      the campaign's C2 headers, encryption passphrase or code markers inside a package; sideloaded, temporary or unsigned add-ons
      with access to every website.
    - Lists every add-on with its source, signature, permissions and install date.
  LOG MODE (-LogPath; any OS):
    - Searches proxy, DNS, firewall, EDR and mail exports (text/CSV/JSON, plain or .gz) for the published
      53 C2 API hosts, 54 campaign domains, add-on IDs, package hashes, header names and code strings.

  The script is read-only: it changes nothing, sends no network traffic and needs no internet access.
  "No findings" means that no configured indicator matched in the data that was read. It does not prove
  that a computer is clean.

.PARAMETER LogPath      Files or folders of exported logs to search (switches to log mode).
.PARAMETER HostAndLogs  With -LogPath, also run the host check.
.PARAMETER OutDir       Write addons.csv, findings.csv and summary.json here.
.PARAMETER IocFile      Extra indicators (CSV/text lines: type,value,comment; types id, domain, sha256, string).
                        Use it to add indicators published after this version without editing the script.
.PARAMETER ShowAll      Print every add-on in the console, not only flagged ones.
.PARAMETER IncludeBuiltIn  Also list Firefox built-in and system add-ons.
.PARAMETER NoPackageScan   Do not open .xpi packages (faster; skips hash and content checks).
.PARAMETER RootPath     Check an offline copy or mounted disk image laid out like a system drive (skips the registry).
.PARAMETER Platform     With -RootPath: Windows, Linux or macOS layout (default: the running OS).

.NOTES
  Exit codes: 0 no indicator matched, 2 medium findings (review), 3 high or critical findings (investigate), 4 error.
  Source: Socket "19 Malicious Firefox Add-ons Steal Banking Credentials From Banco do Brasil Corporate Customers"
  (14 Dec 2026), IOC section: 20 add-on IDs with AMO listing IDs and versions, 54 domains (53 C2), 89 package
  hashes mapped to ID and version, and the code strings Socket lists for hunting. Cross-checked with The Hacker News,
  Cybersecurity News and two public IOC extractions (all matched).
  Version 1.0.0 (16 Dec 2026). License: MIT.
#>
[CmdletBinding()]
param(
    [string[]]$LogPath,
    [switch]$HostAndLogs,
    [string]$OutDir,
    [string]$IocFile,
    [switch]$ShowAll,
    [switch]$IncludeBuiltIn,
    [switch]$NoPackageScan,
    [string]$RootPath,
    [ValidateSet('Auto', 'Windows', 'Linux', 'macOS')][string]$Platform = 'Auto'
)

$Version = '1.0.0'
$AdvisoryId = 'VTS-SA-2026-1216-FIREFOXBANKING'

# ================================================================ indicators (published sources only)
# Primary source: Socket Threat Research, 14 Dec 2026, IOC section (full report text). Cross-checked against The Hacker
# News (20 IDs), Cybersecurity News (C2 host, 2 hashes) and two public IOC extractions; all values matched.
$IOC_Ids = [ordered]@{
    'verificacao-chavej@chavejverificacao.com'            = 'Verificação Completa Chave J (AMO 2979084, version 3.2.5)'
    'chavej-verificacao-completa@chavejverificacao.com'   = 'Verificação Completa (AMO 2979109, version 3.1.0)'
    'diagnostico-usuario@chavejverificacao.com'           = 'Diagnostico Usuario (AMO 2979126, versions 2.0.0 to 2.0.2)'
    'diagnostico-usuarios@websessiondiagnostic.com'       = 'GF Diagnostico Usuarios (AMO 3053136, versions 3.0.3 to 6.3.6)'
    'cliente-usuario@chavejverificacao.com'               = 'Diagnostico Usuario (AMO 3072172, versions 2.8.2 to 3.2.4)'
    'empresas@diagnosticoweb.com'                         = 'Diagnostico Empresas (AMO 3098785, versions 1.0.0 to 1.1.2)'
    'cliente@chronvera.com'                               = 'Chronvera Diagnostico (AMO 3098974, versions 1.0.0 to 1.1.3)'
    'chronverasedan@unosedan.com'                         = 'SedanChronvera Diagnostico (AMO 3104931, versions 1.0.0 to 1.1.5)'
    'corsasedan@corsasedan.com'                           = 'corsasedan Diagnostico (AMO 3104937, versions 1.0.0 to 1.1.8)'
    'cliente@bb.com.br'                                   = 'Analistas Diagnostico (AMO 3111438, version 1.0.0)'
    'auditoria@bb.com.br'                                 = 'Analista Diagnostico (AMO 3111430, versions 1.0.0 to 1.0.6)'
    'portal@bb.com.br'                                    = 'Cliente Juridica (AMO 3118601, versions 1.0.0 to 1.0.4)'
    'gestor@bb.com.br'                                    = 'Gestor Juridica (AMO 3118615, versions 1.0.2 to 1.0.5)'
    'parte@bb.com.br'                                     = 'Modulo Juridica (AMO 3125840, versions 1.0.1, 1.0.2, 1.0.3 and 1.0.8)'
    'juridica@bb.com.br'                                  = 'Gerenciador Juridica (AMO 3125847, versions 1.0.1, 1.0.3, 1.0.4, 1.0.6 and 1.0.7)'
    'aporte@bb.com.br'                                    = 'Modulo Empresas (AMO 3134771, versions 1.0.1, 1.0.2, 1.0.3 and 1.0.4)'
    'grupo@bb.com.br'                                     = 'Diagnosticoseg Cliente (AMO 3143039, versions 1.0.1, 1.0.2, 1.0.3, 1.0.5 and 1.0.6)'
    'seg@bb.com.br'                                       = 'segModulo Clientes (AMO 3143041, versions 1.0.1, 1.0.2, 1.0.3, 1.0.4 and 1.0.6)'
    'portalcliente@bb.com.br'                             = 'BBModulo Gerente (AMO 3152316, versions 1.0.1 and 1.0.3)'
    'diagnostico-usuario@websessiondiagnostic.com'        = 'Diagnostico Usuarios (blocked by Mozilla 28 Aug 2026, versions 2.0.2, 3.0.5 and 4.0.2)'
}
# Socket: each of the 53 C2 domains was used as https://api.<domain>/api/ (conexaoprotocolo.com was never used as C2)
$IOC_C2Hosts = [ordered]@{}
# The 54 threat-actor domains in Socket's IOC list, in registration order (5 Jan to 7 Dec 2026)
$IOC_AttackerDomains = @(
    'chavejdiagnosticoib.com'
    'chavejdiagnosticos.com'
    'chavejdiagnosticopj.com'
    'chavejverificacao.com'
    'autodiagnosticopj.com'
    'diagnosticoacesso.com'
    'diagnosticonet.com'
    'diagnosticoportal.com'
    'clienteeusuario.com'
    'usuariodeacesso.com'
    'portalsessiondiagnostic.com'
    'sessionstateanalyzer.com'
    'websessiondiagnostic.com'
    'conexaoliberada.com'
    'conexaoprotocolo.com'
    'conexaousuario.com'
    'cloud-layer-labs.com'
    'core-dataflow.com'
    'global-route-hub.com'
    'aureonwatchwes.com'
    'chronvera.com'
    'maisondutempsa.com'
    'corsasedan.com'
    'temprasedan.com'
    'unosedan.com'
    'dubaipordosul.com'
    'floripapordosul.com'
    'mikonospordosul.com'
    'balneariopapordosul.com'
    'globalfactwire.com'
    'primepriefing.com'
    'metricnewsdaily.com'
    'axisreports.com'
    'vertexlnsights.com'
    'lumvinox.com'
    'nexocra.com'
    'vareltrix.com'
    'zensatia.com'
    'kyantos.com'
    'kryzloa.com'
    'olyxias.com'
    'viacntora.com'
    'thrysveo.com'
    'zelsora.com'
    'rubytavern.com'
    'turboember.com'
    'biosincronia.com'
    'terrafluxo.com'
    'veridiaecso.com'
    'ecoluamen.com'
    'sustentiahub.com'
    'biodinamixnet.com'
    'orizonverde.com'
    'partbela.com'
)
foreach ($d in $IOC_AttackerDomains) { if ($d -ne 'conexaoprotocolo.com') { $IOC_C2Hosts['api.' + $d] = 'C2 API host (Socket: https://api.' + $d + '/api/)' } }
# Domain used only inside an add-on ID and NOT in Socket's domain list: review, do not block blindly
$IOC_IdDomains = [ordered]@{
    'diagnosticoweb.com' = 'Domain of add-on ID empresas@diagnosticoweb.com (not in Socket''s domain list)'
}
# The legitimate bank domain: never an indicator by itself, but no genuine add-on uses it as its ID.
$ImpersonatedIdDomains = @('bb.com.br')
$IOC_Sha256 = [ordered]@{
    '3fb63f17bf5581f478b90588c2d01823a6b1e104dda4c5fa3c82340a587e68f3' = '177-byte "Global Route Hub" placeholder page served by new C2 domains (Socket)'
    'f0e2066bef7e41d3ad2249510f7472948d9b7ee1231ddeaea113a03183f3b899' = 'Add-on package verificacao-chavej@chavejverificacao.com 3.2.5 (Socket)'
    '53d25d00d2740a5ac13c2f7ccc7a63d94b19e9624e7bbc2b71a744e8149300de' = 'Add-on package chavej-verificacao-completa@chavejverificacao.com 3.1.0 (Socket)'
    'b9ea326b3c457ec39164f1bef3df03cebf81c2ea3ccacd8cdbce579e02fe9056' = 'Add-on package diagnostico-usuario@chavejverificacao.com 2.0.0 (Socket)'
    '927afc12e9a88925c8e19f8fb103317bcef88d4fd15234974e5759d9e6e8dd6e' = 'Add-on package diagnostico-usuario@chavejverificacao.com 2.0.1 (Socket)'
    '0aae8fad53fd3712446a561b558dbfdefa174ff4ef5170383ecb8b549b24cac9' = 'Add-on package diagnostico-usuario@chavejverificacao.com 2.0.2 (Socket)'
    'c248629dc1491570860bb4a0a6e7150c44bf2bd13ba70d33ff50b7f0390b6d75' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 3.0.3 (Socket)'
    'f3e8686d76abdafac346b4491bfdddd17d1076601e489dff4e0a64f31c8b18be' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 4.1.0 (Socket)'
    '92a08944dcbe221efacbb26c9b4d9a3d3abed99bd848514b0ae31582fbae8f02' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 5.0.1 (Socket)'
    '5a5df3ae1b43fc4244d1d0bb008dd8e2c42076928b130cee31a01bc412d63885' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 5.2.1 (Socket)'
    '9d2e55f61004ccfd8a21cdce5eda5680acac0c3c3163f2714fe8a12e258a44df' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.0.0 (Socket)'
    'fd8e21d629f716b1946cf0ecb91c5c44f9aca0d4f0a467bac5c57117084e42df' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.0.1 (Socket)'
    '1546a5a5e4b6b71cd2a20d8797586f73d93e08bf15054a166c4e17bb45eb76ee' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.2.1 (Socket)'
    'd46f2afea6fffea5ad7eb82f2d0f5197661768f6a4b547d27806037e4f6f390b' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.2.2 (Socket)'
    'a086f40795eea3faae52da33918cc3b03562ca523ea18bff1d1ca0ffd8b82d54' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.2.3 (Socket)'
    '62a7050b3ed0da7832d77d4b4341a1b6d1cf09841bdf217587fa4cf080c38b1d' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.2.5 (Socket)'
    'e868c7f2fa2bef93b64901d598771da95d21feda6ab7363d56c3c7b4e98a182c' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.0 (Socket)'
    '85fd41b3b2e6cd9c297847b02e0101c4133e619b64dabc15e33c54915baefab9' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.1 (Socket)'
    '28f753e6d83c777242367f658d2e646277bf9ca4d011961194c364f3ec65caf3' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.2 (Socket)'
    'ca4380360c50f714ac8ce39577fcf7e9ff0afa54cfd5176e7bacd25f1dec87e7' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.4 (Socket)'
    'bf0ba767f671a1a0740f00f26e817bb6919d63a3f5bc2a1ec49cefd3233b09b0' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.5 (Socket)'
    '7f11c9b8d1cdf0ac86e0b869921c6b703a770a39e98cfc655877cc8a65ca2413' = 'Add-on package diagnostico-usuarios@websessiondiagnostic.com 6.3.6 (Socket)'
    '20575c79b21eae5ee50a1a40a9cb483ef4d33de4452efdbc16fcc43c704c3dc3' = 'Add-on package cliente-usuario@chavejverificacao.com 2.8.2 (Socket)'
    '6596cf57e729c31ea1d3e1a48f99b559a8950cbc6daee414c61517b538c08dbf' = 'Add-on package cliente-usuario@chavejverificacao.com 2.9.0 (Socket)'
    'cc3335563c9adbf60409db6add75c8391d039fe320f7ca1cfbc13496294342bc' = 'Add-on package cliente-usuario@chavejverificacao.com 3.0.1 (Socket)'
    '3c7734425f0c9d3348ce64512ad61ffd166bd1920054c1b1458d83064d6b9184' = 'Add-on package cliente-usuario@chavejverificacao.com 3.0.2 (Socket)'
    '68a0636f81dd695a82644b90089f11f4b3c349f168e84fe832beafde87279566' = 'Add-on package cliente-usuario@chavejverificacao.com 3.1.0 (Socket)'
    '72433ac6b42eb76da14a15fb69e4ca60448535a814ca1e5225e388882bad2065' = 'Add-on package cliente-usuario@chavejverificacao.com 3.1.1 (Socket)'
    '0a8889a37da8d10d4f72fd316b06f004b76a095f55cbd7c66e7c7c55d7279158' = 'Add-on package cliente-usuario@chavejverificacao.com 3.1.3 (Socket)'
    'a47edcd75c5926da9959648224ce94d412d7e35a4ba06f07884c9ceb4b8b0c73' = 'Add-on package cliente-usuario@chavejverificacao.com 3.1.5 (Socket)'
    '1086a862a6b9549ef074c2ac3a6223ce58b86e1c2ba67c7d7a5bd5f6f1a5fa4a' = 'Add-on package cliente-usuario@chavejverificacao.com 3.2.0 (Socket)'
    'f25d3f96b85710e5c3e07e17ada9c8209b421ac608402e0dc36681b4956130d7' = 'Add-on package cliente-usuario@chavejverificacao.com 3.2.1 (Socket)'
    '45d8c92ebae622dba7841e77c485d8ce992330e4b97eb8cf1171af66543ab7d3' = 'Add-on package cliente-usuario@chavejverificacao.com 3.2.4 (Socket)'
    'd48a0d01953f3d07720ae5129903ee16cdd8c4383462aa3945b9e59f43217cad' = 'Add-on package empresas@diagnosticoweb.com 1.0.0 (Socket)'
    '9e5c3e6b1570a0d33dadae6807e76b158bb01adab5c0446fb0ec6062b55f29f1' = 'Add-on package empresas@diagnosticoweb.com 1.1.0 (Socket)'
    '9c4820c1d61add5a3f11081aad725004d279b2b2d10ba63ad2db8fb2e843f2aa' = 'Add-on package empresas@diagnosticoweb.com 1.1.2 (Socket)'
    '7eec4e85dcfab50864918a911fb9be7c5a17a7d4d58a8a4b9af6fac80b808b25' = 'Add-on package cliente@chronvera.com 1.0.0 (Socket)'
    '77dbcb17c8db2eed7a1a55626684793578ef95ed330ad741a5798c9e4c79ad97' = 'Add-on package cliente@chronvera.com 1.1.1 (Socket)'
    '26a285d5e0adb25b7edce56f682267e3f3f95e5a6fa38242732137683e5cff9e' = 'Add-on package cliente@chronvera.com 1.1.3 (Socket)'
    '8b4326a9dee0a82712e819663eaf9506a9173891fcf5a804849e3229bd1be513' = 'Add-on package chronverasedan@unosedan.com 1.0.0 (Socket)'
    'cff8aacd90a76e7f73c71f7a21a85d981f4c15ee5c5ce1beb298e267fbc2ecaf' = 'Add-on package chronverasedan@unosedan.com 1.1.1 (Socket)'
    'b08b9d489118574a617858dbcf2d51084e161d349bf48f33818be51a3147ab8a' = 'Add-on package chronverasedan@unosedan.com 1.1.2 (Socket)'
    '9cc493a02e05886d202085dc06cfc38b2284b27146d0b6c6ba7edf70e09b14d4' = 'Add-on package chronverasedan@unosedan.com 1.1.3 (Socket)'
    'bdffa4d8dc4cd76d1d8eb263a7904f7f4d8267c704c275d6f39b0ea2eb9d6b2f' = 'Add-on package chronverasedan@unosedan.com 1.1.4 (Socket)'
    '9531f3910d7e2339adb572c40964d3b8084fc5e597a030dd3ae3b4117d7ec9ae' = 'Add-on package chronverasedan@unosedan.com 1.1.5 (Socket)'
    'e32a87effc5b505aa3413060be4c62cbc77f7aecbbe98f431285204a2183fb1e' = 'Add-on package corsasedan@corsasedan.com 1.0.0 (Socket)'
    '7a5c6f486fa65a16b98099e5ef8e3836555092836676327e06e2a421541cbb88' = 'Add-on package corsasedan@corsasedan.com 1.1.0 (Socket)'
    '5fc473f96ceac24c83e9a0356a842e7554c333af73489d85cc8831bf94753375' = 'Add-on package corsasedan@corsasedan.com 1.1.6 (Socket)'
    '793c9728caefa16e7da95633d1ac6cad973352a35cb74b43b3b222706f1d7b5c' = 'Add-on package corsasedan@corsasedan.com 1.1.8 (Socket)'
    'cb79f11e75e876fb660c824211c056afd238df2b04f308a757f6040132f8fd59' = 'Add-on package cliente@bb.com.br 1.0.0 (Socket)'
    'ef9d850c558273983b10faf5b7713ab00235b85ec27b2528dfe8d08dd7506f97' = 'Add-on package auditoria@bb.com.br 1.0.0 (Socket)'
    '2e6700a1fbd4f5da733034e051390b627cc28ef8b4a330c4908c8f93299c0201' = 'Add-on package auditoria@bb.com.br 1.0.1 (Socket)'
    '8ae10d9d2a9bbd3bda488c12804b4134572dfe0f5c0ac41e7f97b2d9547eb139' = 'Add-on package auditoria@bb.com.br 1.0.3 (Socket)'
    '5be25f4d8136c675ae5257ac30afa84f7bb7b9b44e7aab94879eb9e49501cd34' = 'Add-on package auditoria@bb.com.br 1.0.4 (Socket)'
    '7fdb2a00b152da3927c47907d22518effba1657928b8b896b5e755001d2fa57e' = 'Add-on package auditoria@bb.com.br 1.0.5 (Socket)'
    '813eeacb7e6e40cb973f5c847da19e0daa4a56bb1040bf97de2814a9651a8ec0' = 'Add-on package auditoria@bb.com.br 1.0.6 (Socket)'
    '6067d51d62fb897759557696fded90118280d62f4525491d4859c9a1e138e9e0' = 'Add-on package portal@bb.com.br 1.0.0 (Socket)'
    'f54ad923fc9ceaef3d2af35f329451f5b1b58cf477794e415f4117f78b85ef87' = 'Add-on package portal@bb.com.br 1.0.1 (Socket)'
    '681ccea9ac38954e68f7b3e0e624f78e0ff31ef8cb0a56f2c32610f21167fd3a' = 'Add-on package portal@bb.com.br 1.0.2 (Socket)'
    '6193a749cdcf381a0800b58509bf918afb81786c056f0e45cea4ea6f5e5ef4e8' = 'Add-on package portal@bb.com.br 1.0.3 (Socket)'
    'cf8bb4d23099160a365dad622ceeab65a0c065a833c56e085753aebe6e0e8945' = 'Add-on package portal@bb.com.br 1.0.4 (Socket)'
    '21ed6adc4c80b73a347f4215683865a8cb2788f0da864819a20d51719be3f543' = 'Add-on package gestor@bb.com.br 1.0.2 (Socket)'
    '199e39a53135873385dd64722e09a4516b43b8dcddb720b9d626c95dce382499' = 'Add-on package gestor@bb.com.br 1.0.3 (Socket)'
    'ce8a9f32b7edd9be6138a7600c272af91aa45030a5a72ee20d2b231521852eac' = 'Add-on package gestor@bb.com.br 1.0.4 (Socket)'
    '1bb0a3ea921eab7e3ec94e99c44540cea31107324515739b73d9f1f1392b0190' = 'Add-on package gestor@bb.com.br 1.0.5 (Socket)'
    'b9b7bc7f79d1f46a5ccbeaedd637c64d1326e6c7ee91472e434bdd8b59588506' = 'Add-on package parte@bb.com.br 1.0.1 (Socket)'
    '6475e0b4c4dbb863dd1d2a2d0f895b3049e6cca2b22874bb5a84c8a604cf02e8' = 'Add-on package parte@bb.com.br 1.0.2 (Socket)'
    '4fc737ea8efa28e28986291b9c2b45c76be3779eb96520afcef3edae51ce9b20' = 'Add-on package parte@bb.com.br 1.0.3 (Socket)'
    '5c00b7e7a50b3c45bea0d6a782fbf8883cc6752461000a3d4d80d68ba3207ef5' = 'Add-on package parte@bb.com.br 1.0.8 (Socket)'
    'a92a8c50a94a3e4a6344f7fd46229ebeae4793f4cef35dec33d76572f6ecb644' = 'Add-on package juridica@bb.com.br 1.0.1 (Socket)'
    'e021072ee3a0b4421e81eb9c0a1ce72078f46878d062062efa66f591c94d464d' = 'Add-on package juridica@bb.com.br 1.0.3 (Socket)'
    'abf6fbd09361bf8db595ff31f3aca6876cd84b7bf600e08c101b1d2deeb47422' = 'Add-on package juridica@bb.com.br 1.0.4 (Socket)'
    '0281511aa5858f5625250d5dc809533d1acfb9b16739a7d5548f0f060a9d4e5c' = 'Add-on package juridica@bb.com.br 1.0.6 (Socket)'
    '400ea79369e9841ed929d2a14b1e3258999410a632e2dfa782bc09faf198a47b' = 'Add-on package juridica@bb.com.br 1.0.7 (Socket)'
    '036dfb0aff97e1df5d1b19b4b6e844a4cb459571dc275b8150cd5824e90c680b' = 'Add-on package aporte@bb.com.br 1.0.1 (Socket)'
    'be88a47b987d806bbd7f3b19d4c209fe1e3b8818017fbad4bc0a2b123102f53b' = 'Add-on package aporte@bb.com.br 1.0.2 (Socket)'
    '92a4b6dde9a3b3e6dda6b3734785779d8bb1c7c5756d48bcdca1eb74c2568c11' = 'Add-on package aporte@bb.com.br 1.0.3 (Socket)'
    'c96f8af3b802e9b48082f43140dbe2cea92867dd28d8e2392c005a6e8fae98c3' = 'Add-on package aporte@bb.com.br 1.0.4 (Socket)'
    'ad960e2349156188fbb645dfa280e93278ced3b9812a9141f095244e7c381d10' = 'Add-on package grupo@bb.com.br 1.0.1 (Socket)'
    '6caad4163bd2e85b57872e031b0b3aaa78e0caa366bae5c206ce05e75a9843be' = 'Add-on package grupo@bb.com.br 1.0.2 (Socket)'
    '59a4f9a759a23230e61d83d653497b0a5657e2733413a1e1b651261470d0b2d3' = 'Add-on package grupo@bb.com.br 1.0.3 (Socket)'
    '3c041d4e3e34fbaffa91036ed84189fff59739b87263f6a4e2a3388b1ed5c240' = 'Add-on package grupo@bb.com.br 1.0.5 (Socket)'
    '9925dfe3317001f7e725b7406b919c81cab41031488a4301fa34c4bcb354bbc7' = 'Add-on package grupo@bb.com.br 1.0.6 (Socket)'
    'fa5b29fca0d46d7ca2435e12714ef90ca795999c1764d654247bcabcaef3e831' = 'Add-on package seg@bb.com.br 1.0.1 (Socket)'
    'b9e42c6492d57035e4a4d497f728227c047435f575fd720cee3769119576dfff' = 'Add-on package seg@bb.com.br 1.0.2 (Socket)'
    '198034edbc527a6536cf87f7ec69b37f0719dc850049a14f4c49891c524ddf88' = 'Add-on package seg@bb.com.br 1.0.3 (Socket)'
    '692d1549713f14f5791924e39d0ea67660eb969bf1b1e635999c0244d666ae7a' = 'Add-on package seg@bb.com.br 1.0.4 (Socket)'
    '512774e38e4b608497354a9b2ec9f1edca8de9f8646903788db1e9f7f135d7f1' = 'Add-on package seg@bb.com.br 1.0.6 (Socket)'
    '6d83d7c43ee773eb8466029585373a34d7a879e505875727c10e35b82276c0c1' = 'Add-on package portalcliente@bb.com.br 1.0.1 (Socket)'
    '09c754c557ef2fb0a878f4a41a5ee22017d7573e8205500f9c971e11b42888f1' = 'Add-on package portalcliente@bb.com.br 1.0.3 (Socket)'
}
# Strings in add-on code or traffic that Socket lists as pointing to this family (HIGH in packages and logs)
$IOC_StrongStrings = [ordered]@{
    'X-Transport-Enc'                            = 'C2 encryption header (from 19 Oct 2026)'
    'X-Cache-Tag'                                = 'Renamed C2 encryption header (from 30 Oct 2026)'
    'X-Poll-Type'                                = 'C2 command-polling header (fast/standard)'
    'MaisonDuTemps-Transport-v1-7kN2pQx9mL4wR8'  = 'Hard-coded C2 encryption passphrase'
    'spmeTuDnosiaM'                              = 'Reversed fragment of the C2 passphrase'
    'AUTOATENDIMENTO_MODAL_SUBMIT'               = 'Fake bank dialog submit message'
    'DRAW_SURFACE'                               = 'Remote overlay command'
    'decodeAnchor'                               = 'Base64 route-catalogue decoder'
    'jarsByPeer'                                 = 'Cookie collection structure'
    'extinput_token'                             = 'Field-capture token'
}
# Weaker strings (MEDIUM; review in context)
$IOC_WeakStrings = [ordered]@{
    'UNINSTALL_EXTENSION'                         = 'Remote self-removal command name (also a common word pair; review in context)'
    'Selecione uma conta e informe a senha'       = 'Fake account-and-password dialog text'
    'Global Route Hub'                            = 'Title of the placeholder landing page'
}
# Bank page markers the add-ons hook. Genuine bank traffic contains them too, so they are checked ONLY inside add-on
# packages (MEDIUM), never in logs.
$IOC_PackageStrings = [ordered]@{
    'div-senha-conta'           = 'Bank account-password dialog element targeted by the fake dialog'
    '/cfe-acesso/api/v2/token/' = 'Bank token login path hooked by the add-ons'
    'cfe-access-token'          = 'Bank session token name read by the add-ons'
}
$IOC_Names = @($IOC_Ids.Values | ForEach-Object { ($_ -replace '\s*\(.*\)$', '').ToLowerInvariant() })
# Names Firefox shows with accents, and BB/PJ-branded names the installed add-ons show after updates (Socket)
$IOC_Names += @('verificação completa chave j', 'verificação completa', 'verificação completa chave', 'verificação',
    'atendimento empresa bb', 'gestor bb pj', 'proteção (bb segurança)', 'protecao (bb seguranca)', 'operador (pj)', 'seg modulo')
$IOC_Names = @($IOC_Names | Sort-Object -Unique)
$NamePattern = '(?i)(diagn[oó]stic|juridic|jur[ií]dica|chave ?j|bb ?m[oó]dulo|m[oó]dulo (empresas|juridica|gerente|clientes)|banco do brasil|bb digital|seg ?m[oó]dulo|bb pj|empresa bb|bb seguran[cç]a)'

# ================================================================ state and helpers
$script:Notes = New-Object System.Collections.Generic.List[string]
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Inventory = New-Object System.Collections.Generic.List[object]
$script:ProfilesRead = 0
$script:PackagesRead = 0
$LevelRank = @{ 'CRITICAL' = 4; 'HIGH' = 3; 'MEDIUM' = 2; 'LOW' = 1; 'INFO' = 0 }

function Add-Finding($level, $category, $user, $item, $detail, $path) {
    $script:Findings.Add([pscustomobject]@{ Level = $level; Category = $category; User = $user; Item = $item; Detail = $detail; Path = $path })
}

function ConvertFrom-JsonText([string]$text, [string]$label) {
    if ([string]::IsNullOrWhiteSpace($text)) { return $null }
    try {
        if ($PSVersionTable.PSEdition -eq 'Core') { return ($text | ConvertFrom-Json -AsHashtable -ErrorAction Stop) }
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $ser.MaxJsonLength = [int]::MaxValue
        $ser.RecursionLimit = 1000
        return $ser.DeserializeObject($text)
    }
    catch { $script:Notes.Add("Invalid JSON in $label"); return $null }
}

function Read-JsonFile([string]$path) {
    try { $text = [System.IO.File]::ReadAllText($path) }
    catch { $script:Notes.Add("Cannot read $path ($($_.Exception.Message))"); return $null }
    return (ConvertFrom-JsonText $text $path)
}

function J($obj, [string]$key) {
    if ($null -eq $obj) { return $null }
    if ($obj -is [System.Collections.IDictionary]) {
        foreach ($k in $obj.Keys) { if ([string]$k -ceq $key) { return $obj[$k] } }
        return $null
    }
    $p = $obj.PSObject.Properties[$key]
    if ($p) { return $p.Value }
    return $null
}

function As-List($v) {
    if ($null -eq $v) { return @() }
    if ($v -is [string] -or $v -is [System.Collections.IDictionary]) { return @($v) }
    if ($v -is [System.Collections.IEnumerable]) { return @($v) }
    return @($v)
}

function Convert-EpochMs($v) {
    $n = 0L
    if ($null -eq $v -or -not [long]::TryParse([string]$v, [ref]$n) -or $n -le 0) { return $null }
    try { return ([datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).AddMilliseconds($n) } catch { return $null }
}

function Test-AmoUrl([string]$url) {
    if (-not $url) { return $false }
    try { $u = [uri]$url } catch { return $false }
    if (-not $u.IsAbsoluteUri) { return $false }
    return ($u.Host -match '(^|\.)(addons\.mozilla\.org|addons\.cdn\.mozilla\.net)$')
}

function Test-BroadHost([string[]]$patterns) {
    foreach ($p in $patterns) {
        if ($p -eq '<all_urls>' -or $p -match '^(\*|https?|wss?)://\*/' -or $p -match '^(\*|https?)://\*$') { return $true }
    }
    return $false
}

function Get-IdDomain([string]$id) {
    if ($id -match '@([A-Za-z0-9.-]+)$') { return $Matches[1].ToLowerInvariant().TrimEnd('.') }
    return ''
}

function Test-DomainIn([string]$domain, $list) {
    foreach ($d in $list) { if ($domain -eq $d -or $domain.EndsWith('.' + $d)) { return $d } }
    return $null
}

# Returns @(level, reason) for an add-on ID, or $null
function Test-AddonId([string]$id) {
    if (-not $id) { return $null }
    $lid = $id.ToLowerInvariant()
    if ($IOC_Ids.Contains($lid)) { return @('CRITICAL', "Published malicious add-on ID ($($IOC_Ids[$lid]))") }
    $dom = Get-IdDomain $lid
    if ($dom) {
        $m = Test-DomainIn $dom $ImpersonatedIdDomains
        if ($m) { return @('CRITICAL', "Add-on ID uses the Banco do Brasil domain $m; the campaign used such IDs and no genuine add-on is known to (Socket advice: treat as suspect)") }
        $m = Test-DomainIn $dom (@($IOC_IdDomains.Keys) + $IOC_AttackerDomains)
        if ($m) { return @('CRITICAL', "Add-on ID uses campaign domain $m") }
    }
    return $null
}

# ================================================================ extra indicators
function Import-IocFile([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { throw "IOC file not found: $path" }
    $n = 0
    foreach ($l in (Get-Content -LiteralPath $path)) {
        $t = $l.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $parts = $t -split '[,;\t]', 3
        if ($parts.Count -lt 2) { continue }
        $type = $parts[0].Trim().Trim('"').ToLowerInvariant()
        $val = $parts[1].Trim().Trim('"')
        $cmt = 'Extra indicator from ' + (Split-Path -Leaf $path)
        if ($parts.Count -ge 3 -and $parts[2].Trim()) { $cmt = $parts[2].Trim().Trim('"') }
        switch ($type) {
            'id' { $script:IOC_Ids[$val.ToLowerInvariant()] = $cmt; $n++ }
            'domain' { $script:IOC_C2Hosts[$val.ToLowerInvariant().Replace('[.]', '.')] = $cmt; $n++ }
            'sha256' { $script:IOC_Sha256[$val.ToLowerInvariant()] = $cmt; $n++ }
            'string' { $script:IOC_StrongStrings[$val] = $cmt; $n++ }
            'type' { }
            default { $script:Notes.Add("IOC file: unknown type '$type' ignored") }
        }
    }
    return $n
}

# ================================================================ platform and users
$IsWin = $false; $IsMac = $false; $IsLin = $false
if ($Platform -eq 'Auto') {
    if ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows) { $IsWin = $true }
    elseif ($IsMacOS) { $IsMac = $true }
    else { $IsLin = $true }
}
elseif ($Platform -eq 'Windows') { $IsWin = $true }
elseif ($Platform -eq 'macOS') { $IsMac = $true }
else { $IsLin = $true }
$PlatformName = if ($IsWin) { 'Windows' } elseif ($IsMac) { 'macOS' } else { 'Linux' }
$LiveWindows = (-not $RootPath) -and $IsWin -and ($PSVersionTable.PSEdition -eq 'Desktop' -or $IsWindows)
$FirefoxAppId = '{ec8030f7-c20a-464f-9b0e-13a3a9e97384}'

function Get-SysRoot {
    if ($RootPath) { return $RootPath }
    if ($IsWin) { if ($env:SystemDrive) { return ($env:SystemDrive + '\') } return 'C:\' }
    return '/'
}

function Get-UserHomes {
    $root = Get-SysRoot
    $list = @()
    if ($IsWin) {
        $skip = @('Public', 'Default', 'Default User', 'All Users', 'defaultuser0', 'WDAGUtilityAccount')
        $list = Get-ChildItem -LiteralPath (Join-Path $root 'Users') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skip -notcontains $_.Name }
    }
    elseif ($IsMac) {
        $list = Get-ChildItem -LiteralPath (Join-Path $root 'Users') -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @('Shared', 'Guest') -and $_.Name -notlike '.*' }
    }
    else {
        $list = @(Get-ChildItem -LiteralPath (Join-Path $root 'home') -Directory -ErrorAction SilentlyContinue)
        $r = Join-Path $root 'root'
        if (Test-Path -LiteralPath $r) { $list += Get-Item -LiteralPath $r -ErrorAction SilentlyContinue }
    }
    foreach ($h in $list) { [pscustomobject]@{ User = $h.Name; Home = $h.FullName } }
}

function Get-BrowserBases([string]$userHome) {
    # Folders that hold profiles.ini and profile folders: @(browser, folder)
    if ($IsWin) {
        $a = Join-Path $userHome 'AppData\Roaming'
        return @(@('Firefox', "$a\Mozilla\Firefox"), @('LibreWolf', "$a\librewolf"), @('Waterfox', "$a\Waterfox"), @('Floorp', "$a\Floorp"))
    }
    if ($IsMac) {
        $a = Join-Path $userHome 'Library/Application Support'
        return @(@('Firefox', "$a/Firefox"), @('LibreWolf', "$a/librewolf"), @('Waterfox', "$a/Waterfox"), @('Floorp', "$a/Floorp"))
    }
    return @(@('Firefox', "$userHome/.mozilla/firefox"), @('Firefox (snap)', "$userHome/snap/firefox/common/.mozilla/firefox"),
        @('Firefox (flatpak)', "$userHome/.var/app/org.mozilla.firefox/.mozilla/firefox"), @('LibreWolf', "$userHome/.librewolf"),
        @('Waterfox', "$userHome/.waterfox"), @('Floorp', "$userHome/.floorp"))
}

function Get-PathOnRoot([string]$p) {
    if (-not $RootPath -or -not $p) { return $p }
    $rel = $p -replace '^[A-Za-z]:[\\/]', '' -replace '^/', ''
    return (Join-Path $RootPath $rel)
}

function Get-Profiles([string]$userHome) {
    $seen = @{}
    foreach ($b in (Get-BrowserBases $userHome)) {
        $base = $b[1]
        if (-not (Test-Path -LiteralPath $base -PathType Container)) { continue }
        $cands = @()
        $ini = Join-Path $base 'profiles.ini'
        if (Test-Path -LiteralPath $ini) {
            $path = $null; $rel = $true
            foreach ($l in (Get-Content -LiteralPath $ini -ErrorAction SilentlyContinue)) {
                if ($l -match '^\s*\[') { if ($path) { $cands += $(if ($rel) { Join-Path $base $path } else { Get-PathOnRoot $path }) }; $path = $null; $rel = $true; continue }
                if ($l -match '^\s*Path\s*=\s*(.+?)\s*$') { $path = $Matches[1] }
                if ($l -match '^\s*IsRelative\s*=\s*0') { $rel = $false }
            }
            if ($path) { $cands += $(if ($rel) { Join-Path $base $path } else { Get-PathOnRoot $path }) }
        }
        $pdirs = @($base, (Join-Path $base 'Profiles'))
        foreach ($pd in $pdirs) {
            $cands += @(Get-ChildItem -LiteralPath $pd -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
        }
        foreach ($c in $cands) {
            if (-not $c -or -not (Test-Path -LiteralPath $c -PathType Container)) { continue }
            $isProf = (Test-Path -LiteralPath (Join-Path $c 'extensions.json')) -or (Test-Path -LiteralPath (Join-Path $c 'prefs.js')) -or (Test-Path -LiteralPath (Join-Path $c 'extensions') -PathType Container)
            if (-not $isProf) { continue }
            $full = (Get-Item -LiteralPath $c).FullName.TrimEnd('\', '/')
            if ($seen.ContainsKey($full)) { continue }
            $seen[$full] = $true
            [pscustomobject]@{ Browser = $b[0]; Dir = $full }
        }
    }
}

# ================================================================ packages (.xpi)
function Get-Sha256([string]$f) {
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [System.IO.File]::OpenRead($f)
        try { return (($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $fs.Dispose(); $sha.Dispose() }
    }
    catch { $script:Notes.Add("Cannot hash $f"); return '' }
}

$script:ZipReady = $false
function Get-PackageStrings([string]$path) {
    # Returns the text of .js/.json/.html files inside an .xpi (or files in an unpacked folder), max 8 MB in total
    $texts = New-Object System.Collections.Generic.List[string]
    $budget = 8MB
    if (Test-Path -LiteralPath $path -PathType Container) {
        foreach ($f in (Get-ChildItem -LiteralPath $path -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '^\.(js|mjs|json|html?)$' })) {
            if ($budget -le 0) { break }
            try { $t = [System.IO.File]::ReadAllText($f.FullName); $budget -= $t.Length; $texts.Add($t) } catch { }
        }
        return $texts
    }
    if (-not $script:ZipReady) {
        try { Add-Type -AssemblyName System.IO.Compression -ErrorAction Stop; Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop } catch { }
        $script:ZipReady = $true
    }
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($path)
        foreach ($e in $zip.Entries) {
            if ($budget -le 0) { break }
            if ($e.FullName -notmatch '(?i)\.(js|mjs|json|html?)$' -or $e.Length -gt 4MB) { continue }
            $sr = New-Object System.IO.StreamReader($e.Open())
            try { $t = $sr.ReadToEnd(); $budget -= $t.Length; $texts.Add($t) } finally { $sr.Dispose() }
        }
    }
    catch { $script:Notes.Add("Cannot open package $path ($($_.Exception.Message))") }
    finally { if ($zip) { $zip.Dispose() } }
    return $texts
}

function Test-Package([string]$user, [string]$id, [string]$path) {
    # Returns a list of reasons; also adds findings
    $out = @()
    if ($NoPackageScan -or -not $path -or -not (Test-Path -LiteralPath $path)) { return $out }
    $script:PackagesRead++
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $h = Get-Sha256 $path
        if ($h -and $IOC_Sha256.Contains($h)) {
            Add-Finding 'CRITICAL' 'Package hash' $user $id "SHA-256 $h = $($IOC_Sha256[$h])" $path
            $out += 'Package SHA-256 matches a published sample'
        }
    }
    $all = (Get-PackageStrings $path) -join "`n"
    if (-not $all) { return $out }
    foreach ($d in $IOC_C2Hosts.Keys) {
        if ($all -match ('(?i)(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + '(?![a-z0-9-]|\.[a-z0-9])')) {
            Add-Finding 'CRITICAL' 'Package content' $user $id "Contains published C2 host $d ($($IOC_C2Hosts[$d]))" $path
            $out += "Contains C2 host $d"
        }
    }
    $hitDoms = @()
    foreach ($d in $IOC_AttackerDomains) {
        if ($IOC_C2Hosts.Keys | Where-Object { $_ -like "*.$d" -and $all.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }) { continue }
        if ($all.IndexOf($d, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $all -match ('(?i)(?<![a-z0-9-])' + [regex]::Escape($d) + '(?![a-z0-9-]|\.[a-z0-9])')) { $hitDoms += $d }
    }
    if ($hitDoms.Count) {
        Add-Finding 'CRITICAL' 'Package content' $user $id ('Contains campaign domain(s) from Socket''s IOC list: ' + ($hitDoms -join ', ')) $path
        $out += 'Contains campaign domain(s) ' + ($hitDoms -join ', ')
    }
    foreach ($d in $IOC_IdDomains.Keys) {
        if ($all -match ('(?i)(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + '(?![a-z0-9-]|\.[a-z0-9])') -and -not ($IOC_C2Hosts.Keys | Where-Object { $_ -like "*.$d" -and $all -match [regex]::Escape($_) })) {
            Add-Finding 'HIGH' 'Package content' $user $id "Contains campaign domain $d ($($IOC_IdDomains[$d]))" $path
            $out += "Contains campaign domain $d"
        }
    }
    $strong = @($IOC_StrongStrings.Keys | Where-Object { $all.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($strong.Count) {
        Add-Finding 'HIGH' 'Package content' $user $id ('Contains C2 header, passphrase or code marker strings: ' + ($strong -join ', ')) $path
        $out += 'Contains ' + ($strong -join ', ')
    }
    $weak = @((@($IOC_WeakStrings.Keys) + @($IOC_PackageStrings.Keys)) | Where-Object { $all.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
    if ($weak.Count) {
        Add-Finding 'MEDIUM' 'Package content' $user $id ('Contains strings seen in the campaign: ' + ($weak -join ', ')) $path
        $out += 'Contains ' + ($weak -join ', ')
    }
    return $out
}

# ================================================================ profile checks
function Read-Prefs([string]$profDir) {
    $prefs = @{}
    $f = Join-Path $profDir 'prefs.js'
    if (-not (Test-Path -LiteralPath $f)) { return $prefs }
    foreach ($l in (Get-Content -LiteralPath $f -ErrorAction SilentlyContinue)) {
        if ($l -match '^\s*user_pref\("([^"]+)",\s*(.+?)\);\s*$') { $prefs[$Matches[1]] = $Matches[2].Trim().Trim('"') }
    }
    return $prefs
}

function Test-Profile($user, $browser, [string]$profDir) {
    $script:ProfilesRead++
    $profName = Split-Path -Leaf $profDir
    $who = "$user ($browser/$profName)"
    $prefs = Read-Prefs $profDir
    if ($prefs['extensions.quarantinedDomains.enabled'] -eq 'false') {
        Add-Finding 'HIGH' 'Firefox setting' $who 'extensions.quarantinedDomains.enabled = false' 'Quarantined-domains protection is switched off, so add-ons can run on protected banking sites. The campaign asked victims to do this.' (Join-Path $profDir 'prefs.js')
    }
    $qIgnored = @{}
    foreach ($k in $prefs.Keys) {
        if ($k -match '^extensions\.quarantineIgnoredByUser\.(.+)$' -and $prefs[$k] -eq 'true') { $qIgnored[$Matches[1].ToLowerInvariant()] = $true }
    }
    $seenIds = @{}
    $j = $null
    $ej = Join-Path $profDir 'extensions.json'
    if (Test-Path -LiteralPath $ej) { $j = Read-JsonFile $ej } else { $script:Notes.Add("No extensions.json in $profDir (profile never started or add-on list unreadable)") }
    foreach ($a in (As-List (J $j 'addons'))) {
        $type = [string](J $a 'type')
        if ($type -and $type -ne 'extension') { continue }
        $id = [string](J $a 'id')
        $lid = $id.ToLowerInvariant()
        $seenIds[$lid] = $true
        $loc = [string](J $a 'location')
        $builtin = ($loc -in @('app-builtin', 'app-system-defaults', 'app-system-addons', 'app-builtin-addons')) -or ((J $a 'isBuiltin') -eq $true) -or ((J $a 'isSystem') -eq $true)
        if ($builtin -and -not $IncludeBuiltIn) { continue }
        $name = [string](J (J $a 'defaultLocale') 'name')
        if (-not $name) { $name = $id }
        $up = J $a 'userPermissions'
        $perms = @(As-List (J $up 'permissions') | Where-Object { $_ -is [string] })
        $origins = @(As-List (J $up 'origins') | Where-Object { $_ -is [string] })
        $broad = Test-BroadHost $origins
        $src = [string](J $a 'sourceURI')
        $signed = J $a 'signedState'
        $blk = J $a 'blocklistState'
        $installed = Convert-EpochMs (J $a 'installDate')
        $updated = Convert-EpochMs (J $a 'updateDate')
        $path = [string](J $a 'path')
        $ppath = Get-PathOnRoot $path
        if (-not $ppath -or -not (Test-Path -LiteralPath $ppath)) {
            $alt = Join-Path (Join-Path $profDir 'extensions') ($id + '.xpi')
            if (Test-Path -LiteralPath $alt) { $ppath = $alt }
        }
        $level = 'INFO'
        $reasons = New-Object System.Collections.Generic.List[string]
        function Raise([string]$lv, [string]$why) {
            if ($LevelRank[$lv] -gt $LevelRank[$level]) { Set-Variable -Name level -Value $lv -Scope 1 }
            $reasons.Add($why)
        }
        $idHit = Test-AddonId $id
        if ($idHit) { Raise $idHit[0] $idHit[1] }
        $nl = $name.ToLowerInvariant().Trim()
        if (-not $idHit -and ($IOC_Names -contains $nl)) { Raise 'HIGH' "Name matches a published malicious listing ('$name') on an unknown ID" }
        elseif (-not $idHit -and $name -match $NamePattern -and $broad) { Raise 'MEDIUM' "Name looks like the campaign's bank 'diagnostic' add-ons and it can access every website" }
        if ($null -ne $blk -and [int]$blk -ge 2) { Raise 'HIGH' 'Blocked by Mozilla (blocklistState 2): remove it' }
        elseif ($null -ne $blk -and [int]$blk -eq 1) { Raise 'MEDIUM' 'Soft-blocked by Mozilla (blocklistState 1)' }
        $qi = ($qIgnored.ContainsKey($lid)) -or ((J $a 'quarantineIgnoredByUser') -eq $true)
        if ($qi) { Raise $(if ($broad) { 'HIGH' } else { 'MEDIUM' }) 'User allowed it to run on quarantined (protected banking) sites' }
        $notAmo = $false
        if ($loc -eq 'temporary') { $notAmo = $true; Raise 'MEDIUM' 'Temporarily loaded (about:debugging)' }
        if ((J $a 'foreignInstall') -eq $true) { $notAmo = $true; Raise 'MEDIUM' 'Installed by another program (sideloaded)' }
        if (-not $builtin -and $null -ne $signed -and [int]$signed -lt 2 -and [int]$signed -ne -1) { $notAmo = $true; Raise 'MEDIUM' "Not signed by Mozilla (signedState $signed)" }
        if (-not $builtin -and $src -and -not (Test-AmoUrl $src)) { $notAmo = $true; Raise 'LOW' "Installed from outside addons.mozilla.org: $src" }
        if ($notAmo -and $broad -and ($perms | Where-Object { $_ -in 'cookies', 'webRequest', 'webRequestBlocking', 'nativeMessaging', 'proxy', 'scripting', 'tabs' })) {
            Raise 'HIGH' 'Not from addons.mozilla.org and can read or change every website'
        }
        if (-not $builtin -and $level -ne 'CRITICAL') {
            foreach ($r in (Test-Package $who $id $ppath)) { $reasons.Add($r) }
            $pk = @($script:Findings | Where-Object { $_.Item -eq $id -and $_.User -eq $who -and $_.Category -like 'Package*' })
            foreach ($f in $pk) { if ($LevelRank[$f.Level] -gt $LevelRank[$level]) { $level = $f.Level } }
        }
        elseif ($level -eq 'CRITICAL' -and -not $NoPackageScan -and $ppath -and (Test-Path -LiteralPath $ppath -PathType Leaf)) {
            $h = Get-Sha256 $ppath; if ($h) { $reasons.Add("SHA-256 $h") }
        }
        if ($builtin) { $level = 'INFO'; $reasons.Clear(); $reasons.Add('Browser built-in') }
        $active = J $a 'active'
        $rec = [pscustomobject]@{
            User = $user; Browser = $browser; Profile = $profName; Id = $id; Name = $name; Version = [string](J $a 'version')
            Enabled = ($active -ne $false); Location = $loc; FromAmo = (Test-AmoUrl $src); Signed = [string]$signed; Blocklist = [string]$blk
            QuarantineIgnored = $qi; AllSites = $broad; Permissions = ($perms -join ' ')
            Installed = $(if ($installed) { $installed.ToString('yyyy-MM-dd HH:mm') + 'Z' } else { '' })
            Updated = $(if ($updated) { $updated.ToString('yyyy-MM-dd HH:mm') + 'Z' } else { '' })
            Level = $level; Reasons = ($reasons -join '; '); Path = $path
        }
        $script:Inventory.Add($rec)
        if ($LevelRank[$level] -ge 2 -and -not ($script:Findings | Where-Object { $_.Item -eq $id -and $_.User -eq $who -and $_.Category -eq 'Add-on' })) {
            Add-Finding $level 'Add-on' $who $id "$name $($rec.Version) | enabled $($rec.Enabled) | installed $($rec.Installed) | $($reasons -join '; ')" $path
        }
    }
    # Packages on disk that the add-on list does not show (left-overs, broken profile, or extensions.json missing)
    $xd = Join-Path $profDir 'extensions'
    foreach ($f in (Get-ChildItem -LiteralPath $xd -ErrorAction SilentlyContinue)) {
        $fid = $f.Name -replace '\.xpi$', ''
        if ($seenIds.ContainsKey($fid.ToLowerInvariant())) { continue }
        $hit = Test-AddonId $fid
        if ($hit) { Add-Finding $hit[0] 'Add-on package on disk' $who $fid "$($hit[1]) | not in extensions.json (left-over or hidden)" $f.FullName; continue }
        $null = Test-Package $who $fid $f.FullName
    }
}

# ================================================================ sideload folders and policies
function Test-SideloadDirs($user, [string]$userHome) {
    $dirs = @()
    if ($userHome) {
        if ($IsWin) { $dirs += Join-Path $userHome "AppData\Roaming\Mozilla\Extensions\$FirefoxAppId" }
        elseif ($IsMac) { $dirs += Join-Path $userHome "Library/Application Support/Mozilla/Extensions/$FirefoxAppId" }
        else { $dirs += Join-Path $userHome ".mozilla/extensions/$FirefoxAppId" }
    }
    else {
        $root = Get-SysRoot
        if ($IsWin) { $dirs += @('Program Files\Mozilla Firefox\browser\extensions', 'Program Files (x86)\Mozilla Firefox\browser\extensions', 'Program Files\Mozilla Firefox\distribution\extensions') | ForEach-Object { Join-Path $root $_ } }
        elseif ($IsMac) { $dirs += @("Library/Application Support/Mozilla/Extensions/$FirefoxAppId", 'Applications/Firefox.app/Contents/Resources/distribution/extensions') | ForEach-Object { Join-Path $root $_ } }
        else { $dirs += @("usr/lib/mozilla/extensions/$FirefoxAppId", "usr/lib64/mozilla/extensions/$FirefoxAppId", "usr/share/mozilla/extensions/$FirefoxAppId", 'usr/lib/firefox/distribution/extensions', 'usr/lib/firefox/browser/extensions', 'opt/firefox/distribution/extensions') | ForEach-Object { Join-Path $root $_ } }
    }
    foreach ($d in $dirs) {
        foreach ($f in (Get-ChildItem -LiteralPath $d -ErrorAction SilentlyContinue)) {
            $fid = $f.Name -replace '\.xpi$', ''
            $hit = Test-AddonId $fid
            if ($hit) { Add-Finding $hit[0] 'Sideload folder' $user $fid $hit[1] $f.FullName }
            else { $null = Test-Package $user $fid $f.FullName }
        }
    }
}

function Test-PolicyObject($scope, $source, $pol) {
    if (-not $pol) { return }
    $es = J $pol 'ExtensionSettings'
    if ($es -is [string]) { $es = ConvertFrom-JsonText $es $source }
    if ($es -is [System.Collections.IDictionary]) {
        foreach ($k in $es.Keys) {
            $hit = Test-AddonId ([string]$k)
            $mode = [string](J $es[$k] 'installation_mode')
            if ($hit -and $mode -ne 'blocked') { Add-Finding $hit[0] 'Policy: ExtensionSettings' $scope $k "$($hit[1]) | installation_mode=$mode" $source }
            $url = [string](J $es[$k] 'install_url')
            if ($url -and $mode -in 'force_installed', 'normal_installed' -and -not (Test-AmoUrl $url)) { Add-Finding 'HIGH' 'Policy: ExtensionSettings' $scope $k "Force-installed from outside addons.mozilla.org: $url" $source }
        }
    }
    foreach ($u in (As-List (J (J $pol 'Extensions') 'Install'))) {
        $u = [string]$u
        if ($u -and -not (Test-AmoUrl $u)) { Add-Finding 'HIGH' 'Policy: Extensions.Install' $scope $u 'Installed by policy from outside addons.mozilla.org' $source }
    }
}

function Test-JsonPolicies {
    $root = Get-SysRoot
    $files = @()
    if ($IsWin) { $files = @('Program Files\Mozilla Firefox\distribution\policies.json', 'Program Files (x86)\Mozilla Firefox\distribution\policies.json') }
    elseif ($IsMac) { $files = @('Applications/Firefox.app/Contents/Resources/distribution/policies.json') }
    else { $files = @('etc/firefox/policies/policies.json', 'usr/lib/firefox/distribution/policies.json', 'usr/lib64/firefox/distribution/policies.json', 'opt/firefox/distribution/policies.json', 'usr/lib/firefox-esr/distribution/policies.json') }
    foreach ($fp in $files) {
        $f = Join-Path $root $fp
        if (Test-Path -LiteralPath $f) { Test-PolicyObject 'Machine' $f (J (Read-JsonFile $f) 'policies') }
    }
}

function Get-RegRoots {
    $roots = @([pscustomobject]@{ Scope = 'Machine'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE' },
        [pscustomobject]@{ Scope = 'Machine (32-bit)'; Path = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node' })
    foreach ($k in (Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
        if ($k.PSChildName -notmatch '^S-1-5-21-[\d-]+$') { continue }
        $nm = $k.PSChildName
        try { $nm = (New-Object System.Security.Principal.SecurityIdentifier($k.PSChildName)).Translate([System.Security.Principal.NTAccount]).Value } catch { }
        $roots += [pscustomobject]@{ Scope = "User:$nm"; Path = "Registry::HKEY_USERS\$($k.PSChildName)\SOFTWARE" }
    }
    return $roots
}

function Test-Registry {
    foreach ($r in (Get-RegRoots)) {
        # Sideload registrations: value name = add-on ID, data = path
        $sk = "$($r.Path)\Mozilla\Firefox\Extensions"
        $item = Get-Item -LiteralPath $sk -ErrorAction SilentlyContinue
        if ($item) {
            foreach ($n in $item.GetValueNames()) {
                $hit = Test-AddonId $n
                $data = [string]$item.GetValue($n)
                if ($hit) { Add-Finding $hit[0] 'Registry sideload' $r.Scope $n "$($hit[1]) | $data" ($sk -replace '^Registry::', '') }
                elseif ($n) { Add-Finding 'LOW' 'Registry sideload' $r.Scope $n "Add-on registered for sideloading by another program: $data (confirm it is approved)" ($sk -replace '^Registry::', '') }
            }
        }
        $pk = "$($r.Path)\Policies\Mozilla\Firefox"
        if (Test-Path -LiteralPath $pk) {
            $pol = @{}
            $es = (Get-ItemProperty -LiteralPath $pk -ErrorAction SilentlyContinue).ExtensionSettings
            if ($es) { $pol['ExtensionSettings'] = [string]$es }
            $inst = @()
            $ik = Get-Item -LiteralPath "$pk\Extensions\Install" -ErrorAction SilentlyContinue
            if ($ik) { $inst = @($ik.GetValueNames() | ForEach-Object { [string]$ik.GetValue($_) }) }
            $pol['Extensions'] = @{ 'Install' = $inst }
            Test-PolicyObject $r.Scope ($pk -replace '^Registry::', '') $pol
        }
    }
}

# ================================================================ log mode
function Search-Logs([string[]]$paths) {
    $files = @()
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p -PathType Container) { $files += Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
        elseif (Test-Path -LiteralPath $p) { $files += (Resolve-Path -LiteralPath $p).ProviderPath }
        else { $script:Notes.Add("Log path not found: $p") }
    }
    $rx = @()
    $EndRx = '(?![a-z0-9-]|\.[a-z0-9])'
    foreach ($d in $IOC_C2Hosts.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![a-z0-9.-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + $EndRx, 'IgnoreCase'); Level = 'CRITICAL'; Item = $d; Why = $IOC_C2Hosts[$d] } }
    foreach ($d in $IOC_AttackerDomains) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![a-z0-9.@-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + $EndRx, 'IgnoreCase'); Level = 'HIGH'; Item = $d; Why = 'Attacker domain in Socket''s IOC list (C2 or related infrastructure)' } }
    foreach ($d in $IOC_IdDomains.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![a-z0-9.@-])(?:[a-z0-9-]+\.)*' + [regex]::Escape($d) + $EndRx, 'IgnoreCase'); Level = 'MEDIUM'; Item = $d; Why = $IOC_IdDomains[$d] + ' (review)' } }
    foreach ($i in $IOC_Ids.Keys) {
        # IDs under the bank's own domain look like real bank e-mail addresses, so they are MEDIUM in logs
        $lv = if ((Get-IdDomain $i) -in $ImpersonatedIdDomains) { 'MEDIUM' } else { 'CRITICAL' }
        $why = 'Malicious add-on ID: ' + $IOC_Ids[$i] + $(if ($lv -eq 'MEDIUM') { ' (the same text can be a genuine bank e-mail address: check the context)' } else { '' })
        $rx += [pscustomobject]@{ R = [regex]::new('(?<![a-z0-9._%+-])' + [regex]::Escape($i) + $EndRx, 'IgnoreCase'); Level = $lv; Item = $i; Why = $why }
    }
    foreach ($h in $IOC_Sha256.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![0-9a-f])' + $h + '(?![0-9a-f])', 'IgnoreCase'); Level = 'CRITICAL'; Item = $h; Why = $IOC_Sha256[$h] } }
    foreach ($s in $IOC_StrongStrings.Keys) { $rx += [pscustomobject]@{ R = [regex]::new('(?<![A-Za-z0-9-])' + [regex]::Escape($s) + '(?![A-Za-z0-9-])', 'IgnoreCase'); Level = 'HIGH'; Item = $s; Why = $IOC_StrongStrings[$s] } }
    foreach ($s in $IOC_WeakStrings.Keys) { $rx += [pscustomobject]@{ R = [regex]::new([regex]::Escape($s), 'IgnoreCase'); Level = 'MEDIUM'; Item = $s; Why = $IOC_WeakStrings[$s] } }
    # Fast pre-filter: a line is tested in detail only if it contains one of the indicator tokens
    $tok = @($IOC_C2Hosts.Keys) + $IOC_AttackerDomains + @($IOC_IdDomains.Keys) + @($IOC_Ids.Keys) + @($IOC_Sha256.Keys) + @($IOC_StrongStrings.Keys) + @($IOC_WeakStrings.Keys)
    $pre = [regex]::new('(?i)' + (($tok | ForEach-Object { [regex]::Escape([string]$_) }) -join '|'))
    $count = 0
    foreach ($f in $files) {
        $count++
        $reader = $null; $fs = $null; $gz = $null
        try {
            $fs = [System.IO.File]::OpenRead($f)
            if ($f -match '\.gz$') { $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress); $reader = New-Object System.IO.StreamReader($gz) }
            else { $reader = New-Object System.IO.StreamReader($fs) }
            $ln = 0
            while ($null -ne ($line = $reader.ReadLine())) {
                $ln++
                $dec = $line
                if ($line.Contains('%')) { try { $dec = [uri]::UnescapeDataString($line) } catch { } }
                if (-not $pre.IsMatch($dec)) { continue }
                $hitC2 = @()
                foreach ($r in $rx) {
                    if ($r.R.IsMatch($dec)) {
                        if ($r.Level -eq 'CRITICAL' -and $IOC_C2Hosts.Contains($r.Item)) { $hitC2 += $r.Item }
                        elseif (($IOC_AttackerDomains -contains $r.Item) -and ($hitC2 | Where-Object { $_.EndsWith('.' + $r.Item) })) { continue }
                        $snip = $line.Trim()
                        if ($snip.Length -gt 220) { $snip = $snip.Substring(0, 220) + '...' }
                        Add-Finding $r.Level 'Log match' '' $r.Item "$($r.Why) | line $ln | $snip" $f
                    }
                }
            }
        }
        catch { $script:Notes.Add("Cannot read log $f ($($_.Exception.Message))") }
        finally { if ($reader) { $reader.Dispose() }; if ($gz) { $gz.Dispose() }; if ($fs) { $fs.Dispose() } }
    }
    return $count
}

# ================================================================ main
function Invoke-Main {
    $started = Get-Date
    Write-Host "Firefox Banking Add-on Check $Version  |  Vairav advisory $AdvisoryId  |  read-only" -ForegroundColor Cyan
    if ($IocFile) {
        try { $n = Import-IocFile $IocFile; Write-Host "Extra indicators loaded: $n from $IocFile" }
        catch { Write-Host $_.Exception.Message -ForegroundColor Red; return 4 }
    }
    $runHost = (-not $LogPath) -or $HostAndLogs
    $users = @(); $logFiles = 0
    if ($runHost) {
        if ($RootPath -and -not (Test-Path -LiteralPath $RootPath -PathType Container)) { Write-Host "RootPath not found: $RootPath" -ForegroundColor Red; return 4 }
        Write-Host "Host check: $PlatformName$(if ($RootPath) { " (offline copy at $RootPath)" })"
        $users = @(Get-UserHomes)
        if (-not $users.Count) { $script:Notes.Add('No user home folders found') }
        foreach ($u in $users) {
            foreach ($p in (Get-Profiles $u.Home)) { Test-Profile $u.User $p.Browser $p.Dir }
            Test-SideloadDirs $u.User $u.Home
        }
        Test-SideloadDirs 'Machine' $null
        Test-JsonPolicies
        if ($LiveWindows) { Test-Registry }
        elseif ($IsWin) { $script:Notes.Add('Windows registry not checked (offline copy)') }
        if ($script:ProfilesRead -eq 0) { $script:Notes.Add('No Firefox-family profile found for any user: nothing to check on this computer') }
        if ($LiveWindows) {
            try {
                $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                if (-not $admin) { $script:Notes.Add('Not running as Administrator: other users and HKEY_USERS hives may be unreadable') }
            }
            catch { }
        }
        elseif (-not $RootPath -and -not $IsWin) {
            try { if ((& id -u 2>$null) -ne '0') { $script:Notes.Add('Not running as root: other users may be unreadable') } } catch { }
        }
    }
    if ($LogPath) { $logFiles = Search-Logs $LogPath; Write-Host "Log search: $logFiles file(s)" }

    # ---- console output
    $inv = $script:Inventory.ToArray()
    Write-Host ''
    if ($runHost) { Write-Host ("Profiles read: {0}   Add-ons listed: {1}   Packages inspected: {2}" -f $script:ProfilesRead, $inv.Count, $script:PackagesRead) }
    $show = if ($ShowAll) { $inv } else { @($inv | Where-Object { $LevelRank[$_.Level] -ge 2 }) }
    if ($show.Count) {
        Write-Host ''
        Write-Host 'Add-ons' -ForegroundColor Cyan
        foreach ($r in ($show | Sort-Object { - $LevelRank[$_.Level] }, User, Name)) {
            $c = switch ($r.Level) { 'CRITICAL' { 'Red' } 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'Gray' } }
            Write-Host ("  [{0}] {1} | {2} {3} | {4} | {5}/{6}" -f $r.Level, $r.Name, $r.Id, $r.Version, $r.User, $r.Browser, $r.Profile) -ForegroundColor $c
            if ($r.Reasons) { Write-Host "      $($r.Reasons)" }
        }
    }
    $fs = @($script:Findings | Where-Object { $_.Category -ne 'Add-on' } | Sort-Object { - $LevelRank[$_.Level] })
    if ($fs.Count) {
        Write-Host ''
        Write-Host 'Other findings' -ForegroundColor Cyan
        foreach ($f in $fs) {
            $c = switch ($f.Level) { 'CRITICAL' { 'Red' } 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'Gray' } }
            Write-Host ("  [{0}] {1}: {2} | {3}" -f $f.Level, $f.Category, $f.Item, $f.Detail) -ForegroundColor $c
            if ($f.Path) { Write-Host "      $($f.Path)" }
        }
    }
    foreach ($n in ($script:Notes | Select-Object -Unique)) { Write-Host "  note: $n" -ForegroundColor DarkGray }

    $max = 0
    foreach ($f in $script:Findings) { if ($LevelRank[$f.Level] -gt $max) { $max = $LevelRank[$f.Level] } }
    $exit = 0
    if ($max -ge 3) { $exit = 3 } elseif ($max -eq 2) { $exit = 2 }
    Write-Host ''
    switch ($exit) {
        3 { Write-Host 'RESULT: HIGH or CRITICAL findings. Investigate now (advisory section 6.4).' -ForegroundColor Red }
        2 { Write-Host 'RESULT: MEDIUM findings. Review each listed item.' -ForegroundColor Yellow }
        default { Write-Host 'RESULT: No configured indicator matched in the data read. This does not prove the computer is clean.' -ForegroundColor Green }
    }

    if ($OutDir) {
        try {
            New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
            $inv | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'addons.csv')
            $script:Findings.ToArray() | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $OutDir 'findings.csv')
            $sum = [ordered]@{
                tool = 'Firefox-Banking-Addon-Check'; version = $Version; advisory = $AdvisoryId
                computer = [Environment]::MachineName; platform = $PlatformName; root_path = $RootPath
                started = $started.ToString('o'); finished = (Get-Date).ToString('o')
                profiles_read = $script:ProfilesRead; addons_listed = $inv.Count; packages_inspected = $script:PackagesRead; log_files = $logFiles
                findings = @{ critical = @($script:Findings | Where-Object Level -eq 'CRITICAL').Count; high = @($script:Findings | Where-Object Level -eq 'HIGH').Count; medium = @($script:Findings | Where-Object Level -eq 'MEDIUM').Count; low = @($script:Findings | Where-Object Level -eq 'LOW').Count }
                exit_code = $exit; notes = @($script:Notes | Select-Object -Unique)
            }
            $sum | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path (Join-Path $OutDir 'summary.json')
            Write-Host "Reports written to $OutDir"
        }
        catch { Write-Host "Cannot write reports: $($_.Exception.Message)" -ForegroundColor Red; return 4 }
    }
    return $exit
}

if ($MyInvocation.InvocationName -ne '.') {
    $code = 4
    try { $code = Invoke-Main } catch { Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red; $code = 4 }
    exit $code
}
