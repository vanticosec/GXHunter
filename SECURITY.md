# Uso responsável e reporte de vulnerabilidade

## O que o GXHunter é

Uma ferramenta de teste de segurança. Ela envia requisições ativas a uma aplicação e tenta
identificar falhas de controle de acesso, de configuração e de injeção.

## Quem responde pelo uso

Quem executa. A ferramenta não tem como saber se você tem autorização para testar um alvo, e não
vai perguntar além da confirmação na linha de comando. Use só em sistema para o qual você tem
autorização por escrito: contrato de pentest, programa de bug bounty com escopo válido, ou ambiente
seu.

Testar sistema de terceiro sem autorização é crime na maioria das jurisdições. No Brasil, o artigo
154-A do Código Penal trata de invasão de dispositivo informático.

## O que a ferramenta não faz

Nenhum teste grava ou remove dado no alvo. Não existe modo destrutivo, e isso é decisão de projeto,
não configuração que se possa ligar.

Em detalhe. Os métodos de escrita em rota REST vão com corpo JSON malformado, que o parser rejeita
antes de chegar na lógica de negócio. O `DELETE` vai só contra identificador que a leitura confirmou
não existir. Na verificação de métodos do servidor, `PUT` e `DELETE` não são enviados. E toda
requisição que não é leitura fica registrada no log do relatório, sem amostragem, para auditoria do
próprio teste.

Mesmo assim, os testes ativos enviam payload de injeção e tentativas de autenticação inválidas.
Isso gera carga, entra no log do alvo e pode disparar alerta no SOC do cliente. Combine antes.

## Escopo

A ferramenta trava o escopo no host informado. Requisição para qualquer outro host é recusada antes
de sair, e a recusa aparece no log como `fora-de-escopo`. Existe a flag `--no-scope-lock`, que
desliga essa proteção. Não use.

O modo padrão é passivo. Os testes de injeção, de alteração de `GXState` e de limite de tentativas
no login só rodam com `--active`.

## Reportar vulnerabilidade na própria ferramenta

Se você encontrar falha no GXHunter, por exemplo um caminho em que ele escreve no alvo, sai do
escopo, ou vaza credencial coletada para fora do relatório, abra uma issue descrevendo o
comportamento. Se preferir reportar em privado, use a aba Security do repositório.

Trate como prioridade alta qualquer caso em que a ferramenta cause efeito colateral no alvo, porque
isso quebra a promessa central dela.

## Sobre o laboratório

O diretório `lab/` contém um alvo vulnerável simulado, com 28 falhas plantadas de propósito. Ele não
é GeneXus de verdade: é um servidor em Python que reproduz os comportamentos para validar a
ferramenta.

Toda credencial nesse diretório é inventada e está escrita com nome explícito, do tipo
`SENHA-FALSA-DO-LABORATORIO`, para que nem pessoa nem ferramenta de secret scanning confunda com
vazamento. Os domínios usam `.example`, que a RFC 2606 reserva para exemplo. O servidor escuta em
`127.0.0.1` por padrão. Não exponha o laboratório na rede.
