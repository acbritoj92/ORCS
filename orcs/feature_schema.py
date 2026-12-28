"""Versão do schema de features, isolada num módulo leve de propósito.

O ``store`` precisa da versão para gravar/filtrar baseline e alertas, mas não
pode importar ``features`` (que importa ``rules``/numpy): os comandos leves da
CLI (integrity/keys/audit) importam o store e precisam funcionar mesmo com
um módulo de detecção sabotado — é justamente o integrity que vai apontá-lo.
"""

FEATURE_SCHEMA_VERSION = 2
