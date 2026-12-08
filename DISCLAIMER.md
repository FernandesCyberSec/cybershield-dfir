# CyberShield DFIR — Disclaimer and Terms of Use

Version 2 (2026-12-08). These terms complement the [MIT License](LICENSE), which is not changed by them. Installing, running or using CyberShield DFIR, its rules, reports or any output means you accept them. The installer shows them and records in the local audit vault who accepted which version, and when.

## 1. Nature of the software
1.1 CyberShield DFIR is free and open-source software, written by an individual for education, self-learning and use in a lab or on systems of one's own. It is supplied free of charge and outside any commercial activity: it is not sold, has no paid version, no paid support, no service level and no maintenance commitment.
1.2 It is not a certified security product, not a replacement for professional security software or services, and not a forensic tool validated for use in legal proceedings.
1.3 Parts of it were written with the assistance of artificial intelligence (Claude, by Anthropic) under the author's direction (see the Transparency Note in the README).

## 2. No warranty
2.1 The software is provided "as is" and "as available", without warranty of any kind, express or implied, including warranties of merchantability, fitness for a particular purpose, accuracy, completeness, security, availability and non-infringement.
2.2 In particular, there is no warranty that it detects, prevents or reports any attack, intrusion, malware or incident; that its alerts, scores, ATT&CK mappings, legal references or explanations are correct or current; that it works without errors or interruptions; or that it does not affect the performance or stability of the system.

## 3. Limitation of liability
3.1 To the maximum extent permitted by the applicable law, the author and contributors accept no liability for any damage or loss of any kind, direct or indirect, arising from the installation, use, inability to use or results of the software, including: loss or corruption of data; downtime; system or network changes (for example firewall rules, blocked addresses, audit rules, decoy files); undetected or late-detected incidents; false positives and the actions taken because of them; costs of investigation, recovery or legal advice; fines, sanctions or third-party claims; and any decision based on its output.
3.2 Nothing in these terms excludes or limits liability that the applicable law does not allow to be excluded or limited (for example, under Portuguese law, liability for intent (dolo) or gross negligence). If any part of these terms is found invalid, the rest remains in force.

## 4. Your responsibility
4.1 You use the software at your own risk and are solely responsible for how you use it and for the results. Test it first in a virtual machine.
4.2 Use it only on systems and networks that you own or that you are expressly authorised in writing to monitor, examine or test. Unauthorised access, interception or monitoring may be a crime (in Portugal, for example, under Law No. 109/2009, the Cybercrime Law).
4.3 You are responsible for complying with every law that applies to your use, including data protection (the GDPR and Law No. 58/2019: when you monitor or collect data you are the controller), the rules on monitoring workers and the confidentiality of their communications (Labour Code, Articles 20 to 22), and any notification duty (for example NIS2 and Decree-Law No. 125/2025).
4.4 Active responses (blocking an address, changing a firewall, planting decoys, recording commands with auditd, timestamping with an external authority) are your decisions. Review what each option does before enabling it.
4.5 Keep your own backups. The author is not responsible for recovering data or systems.

## 5. Reports, evidence and legal references
5.1 Reports document a process and follow published standards (ISO/IEC 27037, 27041, 27042, RFC 3227, NIST SP 800-61r3, SWGDE). They are not certified legal evidence and the software does not guarantee their admissibility. Use in real proceedings requires a validated method, a qualified examiner and confirmation of the legal basis by a lawyer.
5.2 The legal and regulatory references (NIS2, GDPR, Decree-Law No. 125/2025, Law No. 58/2019, ISO/IEC standards, NIST) are given for information and learning. They are not legal advice, may be incomplete or out of date, and must be checked against the official texts and with a qualified professional.
5.3 Teaching content (explanations, cards, labs, guides) is marked as not part of the evidence and must not be presented as such.

## 6. Third parties
6.1 Third-party software, services and data (for example auditd, Suricata, Wazuh, OpenSnitch, AIDE, rkhunter, ReportLab, MITRE ATT&CK, timestamp authorities) are governed by their own licences and terms. The author does not control them and is not responsible for them, for their availability or for their results.
6.2 Everything runs locally and there is no telemetry. Data leaves the system only through options you enable: forwarding logs to your own SIEM or network folder, and, if you configure a timestamp authority, the SHA-256 of each report (never the report).
6.3 MITRE ATT&CK® and ATT&CK® are registered trademarks of The MITRE Corporation; this project is not affiliated with or endorsed by MITRE. Other product names belong to their owners (see NOTICE).

## 7. Indemnity
To the extent permitted by the applicable law, you agree to hold the author and contributors harmless from any claim by third parties arising from your use of the software in breach of these terms or of the law.

## 8. Applicable law
These terms are governed by Portuguese law, without prejudice to mandatory rules of the user's country of residence that cannot be set aside by agreement.

---

# CyberShield DFIR — Aviso legal e termos de utilização (PT)

Versão 2 (2026-12-08). Estes termos complementam a [Licença MIT](LICENSE), que não alteram. Instalar, executar ou usar o CyberShield DFIR, as suas regras, relatórios ou qualquer resultado significa aceitá-los. O instalador mostra-os e regista no cofre de auditoria local quem aceitou que versão, e quando.

## 1. Natureza do software
1.1 O CyberShield DFIR é software livre e de código aberto, escrito por um particular para fins educativos, de autoaprendizagem e de uso em laboratório ou em sistemas próprios. É fornecido gratuitamente e fora de qualquer atividade comercial: não é vendido, não tem versão paga, suporte pago, nível de serviço nem compromisso de manutenção.
1.2 Não é um produto de segurança certificado, não substitui software ou serviços profissionais de segurança e não é uma ferramenta forense validada para uso em processos judiciais.
1.3 Partes do software foram escritas com assistência de inteligência artificial (Claude, da Anthropic) sob a direção do autor (ver a Nota de Transparência no README).

## 2. Ausência de garantias
2.1 O software é fornecido "tal como está" e "conforme disponível", sem garantias de qualquer tipo, expressas ou implícitas, incluindo garantias de comerciabilidade, adequação a um fim específico, exatidão, completude, segurança, disponibilidade e não violação de direitos.
2.2 Em especial, não se garante que detete, impeça ou comunique qualquer ataque, intrusão, malware ou incidente; que os alertas, pontuações, mapeamentos ATT&CK, referências legais ou explicações estejam corretos ou atualizados; que funcione sem erros ou interrupções; nem que não afete o desempenho ou a estabilidade do sistema.

## 3. Limitação de responsabilidade
3.1 Na máxima medida permitida pela lei aplicável, o autor e os contribuidores não assumem qualquer responsabilidade por danos ou prejuízos de qualquer natureza, diretos ou indiretos, decorrentes da instalação, uso, impossibilidade de uso ou resultados do software, incluindo: perda ou corrupção de dados; indisponibilidade; alterações ao sistema ou à rede (por exemplo regras de firewall, endereços bloqueados, regras de auditoria, ficheiros isco); incidentes não detetados ou detetados tarde; falsos positivos e as ações tomadas por causa deles; custos de investigação, recuperação ou aconselhamento jurídico; coimas, sanções ou reclamações de terceiros; e qualquer decisão baseada nos seus resultados.
3.2 Nada nestes termos exclui ou limita a responsabilidade que a lei aplicável não permita excluir ou limitar (por exemplo, na lei portuguesa, a responsabilidade por dolo ou culpa grave). Se alguma parte destes termos for considerada inválida, as restantes mantêm-se em vigor.

## 4. Responsabilidade do utilizador
4.1 O utilizador usa o software por sua conta e risco e é o único responsável pelo modo como o usa e pelos resultados. Deve testá-lo primeiro numa máquina virtual.
4.2 Só deve usá-lo em sistemas e redes que lhe pertençam ou que esteja expressamente autorizado, por escrito, a monitorizar, examinar ou testar. O acesso, a interceção ou a monitorização sem autorização podem constituir crime (em Portugal, por exemplo, nos termos da Lei n.º 109/2009, Lei do Cibercrime).
4.3 O utilizador é responsável por cumprir toda a lei aplicável ao seu uso, incluindo a proteção de dados (RGPD e Lei n.º 58/2019: quem monitoriza ou recolhe dados é o responsável pelo tratamento), as regras sobre vigilância de trabalhadores e confidencialidade das suas comunicações (Código do Trabalho, artigos 20.º a 22.º) e eventuais deveres de notificação (por exemplo NIS2 e Decreto-Lei n.º 125/2025).
4.4 As respostas ativas (bloquear um endereço, alterar uma firewall, colocar iscos, registar comandos com o auditd, carimbar com uma entidade externa) são decisões do utilizador, que deve rever o que cada opção faz antes de a ativar.
4.5 O utilizador deve manter as suas próprias cópias de segurança. O autor não é responsável pela recuperação de dados ou sistemas.

## 5. Relatórios, prova e referências legais
5.1 Os relatórios documentam um processo e seguem normas publicadas (ISO/IEC 27037, 27041, 27042, RFC 3227, NIST SP 800-61r3, SWGDE). Não são prova legal certificada e o software não garante a sua admissibilidade. O uso em processos reais exige um método validado, um examinador qualificado e a confirmação da base legal por um jurista.
5.2 As referências legais e normativas (NIS2, RGPD, Decreto-Lei n.º 125/2025, Lei n.º 58/2019, normas ISO/IEC, NIST) são dadas a título informativo e de aprendizagem. Não constituem aconselhamento jurídico, podem estar incompletas ou desatualizadas e devem ser confirmadas nos textos oficiais e junto de um profissional qualificado.
5.3 O conteúdo pedagógico (explicações, cartões, laboratórios, guias) está marcado como não fazendo parte da prova e não deve ser apresentado como tal.

## 6. Terceiros
6.1 Software, serviços e dados de terceiros (por exemplo auditd, Suricata, Wazuh, OpenSnitch, AIDE, rkhunter, ReportLab, MITRE ATT&CK, entidades de carimbo temporal) regem-se pelas suas próprias licenças e termos. O autor não os controla e não é responsável por eles, pela sua disponibilidade nem pelos seus resultados.
6.2 Tudo corre localmente e não há telemetria. Só saem dados do sistema através de opções que o utilizador ative: envio de registos para o seu próprio SIEM ou pasta de rede e, se configurar uma entidade de carimbo temporal, o SHA-256 de cada relatório (nunca o relatório).
6.3 MITRE ATT&CK® e ATT&CK® são marcas registadas da The MITRE Corporation; este projeto não é afiliado nem apoiado pela MITRE. Os restantes nomes de produtos pertencem aos seus titulares (ver NOTICE).

## 7. Indemnização
Na medida permitida pela lei aplicável, o utilizador obriga-se a manter o autor e os contribuidores indemnes de qualquer reclamação de terceiros resultante do uso do software em violação destes termos ou da lei.

## 8. Lei aplicável
Estes termos regem-se pela lei portuguesa, sem prejuízo das normas imperativas do país de residência do utilizador que não possam ser afastadas por acordo.
