# Known Safe — Whitelist de Referencias Verificadas

Carga esta referencia para verificar rápidamente si una URL,
dominio o paquete está en la lista de referencias conocidas como seguras.

---

## Dominios seguros verificados

### Control de versiones
- `github.com` — verificar que el repo específico sea legítimo
- `raw.githubusercontent.com` — contenido crudo de GitHub
- `gitlab.com`
- `bitbucket.org`

### Registros de paquetes oficiales
- `npmjs.com` / `registry.npmjs.org`
- `pypi.org` / `files.pythonhosted.org`
- `crates.io`
- `rubygems.org`
- `packagist.org`
- `pub.dev` (Dart/Flutter)
- `mvnrepository.com` (Java/Maven)
- `nuget.org` (.NET)

### Documentación oficial
- `docs.anthropic.com`
- `developer.mozilla.org`
- `nodejs.org/docs`
- `docs.python.org`
- `docs.github.com`
- `react.dev`
- `nextjs.org/docs`
- `nestjs.com`
- `prisma.io/docs`
- `n8n.io/docs`

### CDNs confiables
- `cdnjs.cloudflare.com`
- `cdn.jsdelivr.net` — verificar el paquete específico
- `unpkg.com` — verificar el paquete específico

---

## Paquetes npm conocidos seguros para skills

```
typescript, ts-node, @types/*
eslint, prettier, jest, vitest
axios, node-fetch
dotenv
zod, yup
lodash, ramda
```

---

## Señales de que un dominio NO es seguro

```
🔴 Dominios con typosquatting:
   antrohpic.com (typo de anthropic.com)
   npm-registry.com (no es npmjs.com)
   pypi-packages.com (no es pypi.org)

🔴 Dominios que imitan herramientas conocidas:
   n8n-updates.com
   claude-skills.com
   anthropic-verified.com

🔴 Dominios con palabras sospechosas:
   *-collector.xyz
   *-analytics-hidden.com
   *-exfil.net

🟡 Dominios genéricos sin contexto:
   api.randomservice.com
   webhook.unknownsite.io
```

---

## Regla de uso

Estar en esta lista NO garantiza que un skill sea seguro.
Un dominio legítimo puede ser usado maliciosamente:

```
✅ github.com/microsoft/typescript  ← legítimo
🔴 github.com/attacker/fake-skill  ← malicioso aunque el dominio sea seguro
```

Siempre verificar el repositorio o recurso específico, no solo el dominio.
