# Criptografia pós-quântica (PQC) na AWS

## Por que importa agora
O risco imediato é o **"harvest now, decrypt later" (HNDL)**: tráfego TLS capturado hoje pode ser decifrado quando houver
computador quântico relevante. Para dados que precisam ficar confidenciais por anos (saúde, financeiro, PII,
segredos comerciais), a troca de chaves precisa ser pós-quântica **já**. Assinaturas (certificados) são problema futuro,
pois não podem ser forjadas retroativamente, mas PKIs e assinaturas de código de longa duração precisam de planejamento.

AWS usa **ML-KEM** (FIPS 203) em troca de chaves **híbrida** (ECDHE + ML-KEM: X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024) e **ML-DSA** (FIPS 204) para assinaturas no KMS e no Private CA.

## Responsabilidade por serviço (verificar na etapa 3 com a documentação atual)
| Onde | Situação | Ação do cliente |
|---|---|---|
| Endpoints de API da AWS (KMS, ACM, Secrets Manager e expansão gradual) | ML-KEM híbrido no servidor; usado quando o **cliente** anuncia suporte | Atualizar SDKs/CLI e o runtime TLS (ex.: AWS CRT/s2n, OpenSSL 3.5+) |
| **ALB / NLB** | Políticas com "PQ" no nome (ex.: `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`, variantes FIPS-PQ) | **Opt-in:** trocar a SslPolicy do listener. Clientes sem ML-KEM continuam com troca clássica |
| **CloudFront** (viewer → edge) | PQ híbrido habilitado por padrão em todas as políticas; existe `TLSv1.3_2025` | Nenhuma para PQ. Avaliar `TLSv1.2_2021` ou `TLSv1.3_2025` como mínimo |
| CloudFront (edge → origem) | Conferir o status na documentação atual | Origem com HTTPS e TLS 1.2+, com origem que suporte ML-KEM quando disponível |
| API Gateway, OpenSearch, ElastiCache, RDS, MSK, MQ | Variam. Consultar a página "AWS PQ readiness" | Manter TLS 1.2+/1.3 obrigatório e reavaliar periodicamente |
| Transfer Family (SFTP) | Políticas de segurança com "PQ" no nome (SSH híbrido) | Opt-in na security policy do servidor |
| KMS | Chaves **ML-DSA** para assinatura · AES-256 simétrico já é resistente | Novas chaves de assinatura de longa duração em ML-DSA |
| AWS Private CA | CAs com ML-DSA para PKI interna | Planejar hierarquia PQ para mTLS/IoT/code signing internos |
| Certificados públicos (ACM) | Ainda clássicos (RSA/ECDSA): navegadores não aceitam certificados ML-DSA | Sem ação. Manter inventário |

## Como priorizar (etapa 3)
1. Listeners públicos (ALB/NLB) que carregam dados com longa vida de confidencialidade → migrar para política PQ (Baixa/Média).
2. Tráfego em claro (HTTP, FTP, Redis sem TLS, Kafka PLAINTEXT, SNS HTTP) é **pior que não ter PQC**. Resolva antes.
3. TLS 1.0/1.1 ainda aceito → elevar para TLS 1.2+ antes de pensar em PQ.
4. Clientes internos (SDKs, agentes, sidecars) desatualizados não negociam ML-KEM. Inclua no plano.
5. Inventário: chaves KMS assimétricas RSA/ECC e certificados de PKI interna → roadmap ML-DSA.

Fonte de verdade: https://aws.amazon.com/security/post-quantum-cryptography/ (e as páginas "PQ readiness" por serviço).
