# Tarea 1 - Tópico en el Manejo de Grandes Volúmenes de Datos

**Universidad de Concepción — 2026-2**

Implementamos **Count-Min Sketch (CMS)** y **CountSketch (CS)** en C++ sobre una ventana deslizante de 60 s que avanza cada 10 s, y los usamos para detectar un **DDoS** y un **scan** inyectados en una traza real de tráfico de la red MAWI. Comparamos los sketches con el conteo exacto en error, memoria y latencia de detección.

## Resultados

- Con w = 4096 (80 KB por sketch), los dos sketches detectan ambos ataques en la misma ventana que el conteo exacto, sin falsos positivos ni negativos.
- Con la misma memoria, CountSketch es más preciso: sin ataques, su error relativo medio fue de 3,7 % con w = 4096, frente a 14,5 % de CMS.
- Con w = 256 (5 KB), CMS sobreestima y da la alarma una ventana antes de tiempo, con 2 falsos positivos en promedio.

La tabla completa está en [`actividad 2/actividad2/resultados/tabla_resumen.md`](actividad%202/actividad2/resultados/tabla_resumen.md).

## Integrantes

- Franco Ponce Chacana
- Mario Salgado Orellana

## Datos

- Traza: https://mawi.wide.ad.jp/mawi/samplepoint-F/2018/201812031400.pcap.gz (no se sube al repositorio)
- Semilla de los ataques: **7**
- Ataques: `--start 300 --duration 30 --pps 4000` (DDoS con `--sources 4000`, scan con `--dst-count 60000`)
- Sketches: d = 5, w ∈ {256, 1024, 4096}, φ = 0,01

## Estructura

- `actividad 1/`: ventana deslizante con CMS y CS, y validación contra `exact_hh` en la traza sin ataques.
- `actividad 2/`: detección de DDoS y scan, Δf con CountSketch y CMS-mediana, figuras (`actividad2/figuras/`) y tabla resumen (`actividad2/resultados/tabla_resumen.md`).

## Reproducir

```bash
cd "actividad 1" && ./experimentos.sh ruta/a/traza.bin && python3 analisis.py
cd "actividad 2" && DDOS_PPS=4000 SCAN_PPS=4000 bash run_all.sh
```