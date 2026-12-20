# Screenshots · Скриншоты

[English overview](../../README.md) · [Русское описание](../../README.ru.md)

**Amber Bay** is a fictional walking guide. Follow a bug in its distance filter from file selection to a second check of the logic. Open any screenshot at full size or [try the example in PowerShell](#powershell).

**«Янтарная бухта»** — вымышленный путеводитель. На примере ошибки в фильтре маршрутов покажем, как отобрать файлы и перепроверить замечание модели. Нажмите на снимок, чтобы увеличить его, или [повторите пример в PowerShell](#powershell).

## File selection · Отбор файлов

Git tracks six files. Three pass the review filter. The preview sends no model request.

Из шести файлов под контролем Git три проходят фильтр. На этом этапе программа не обращается к модели.

<p align="center"><a href="preview.png"><img src="preview.png" width="680" alt="Dry run with three files / Предпросмотр трёх отобранных файлов"></a></p>

## Review · Ревью

Line 3 uses `<`. A 5 km walk fails the 5 km filter. The suggested fix is `<=`.

Из-за `<` в строке 3 маршрут длиной 5 км не проходит фильтр «до 5 км». Модель предлагает заменить сравнение на `<=`.

<p align="center"><a href="review.png"><img src="review.png" width="780" alt="Source and suggested fix / Код и предложенное исправление"></a></p>

## Interrupted reply · Обрыв ответа

The reply stopped in the middle of the second finding. The CLI returned the first one with exit code `2` and `complete: false`.

Ответ оборвался на втором замечании. Программа вернула первое замечание, код выхода `2` и признак `complete: false`.

<p align="center"><a href="partial.png"><img src="partial.png" width="680" alt="Recovered finding / Сохранённое замечание"></a></p>

## Project analysis · Анализ проекта

The README says the limit is inclusive. A separate verification request checks the logic finding against the source.

В README сказано, что верхняя граница включается в выборку. Программа отправляет отдельный запрос, чтобы перепроверить замечание по исходному коду.

<p align="center"><a href="analysis.png"><img src="analysis.png" width="720" alt="Logic finding in trails.py / Логическая ошибка в trails.py"></a></p>

## Batch coverage · Полнота пакетной проверки

The run covered all three selected files in one part. The list of incomplete projects is empty.

Все три отобранных файла поместились в одну часть. Список незавершённых проектов пуст.

<p align="center"><a href="batch.png"><img src="batch.png" width="680" alt="Three files reviewed / Проверены три файла"></a></p>

## Recurring patterns · Повторяющиеся ошибки

Of the two [starter entries](../../patterns/seed/CATALOG.md), only `AP-001` is verified and included in the checklist.

Из двух [стартовых примеров](../../patterns/seed/CATALOG.md) только `AP-001` подтверждён и включён в список проверок.

<p align="center"><a href="patterns.png"><img src="patterns.png" width="680" alt="One verified rule and one hypothesis / Одно правило и одна гипотеза"></a></p>

## PowerShell

In a disposable Git repository called `amber-bay` next to `code-review`, save this function as `trails.py`. Add a README that specifies an inclusive distance limit. Stage both files so the directory scanner can see the Python file.

Создайте рядом с `code-review` учебный Git-репозиторий `amber-bay`. Сохраните функцию в `trails.py` и укажите в README, что верхняя граница включается в выборку. Добавьте оба файла в индекс Git, чтобы при проверке каталога программа увидела файл Python.

```python
def within_limit(trail, limit_km):
    """Include walks up to and including the distance limit."""
    return trail.km < limit_km
```

Run the following in PowerShell from `code-review`. The preview and catalog build work offline. The screenshots also include a map, a list of walks, a settings file and a test, so the file count in your example will differ.

Выполните команды в PowerShell из каталога `code-review`. Для отбора файлов и сборки каталога сеть не нужна. На снимках в проекте также есть карта, список маршрутов, настройки и тест, поэтому число файлов в вашем примере будет другим.

```powershell
git -C ../amber-bay ls-files
python review.py review ../amber-bay --dry-run | ConvertFrom-Json | Format-List
python review.py patterns build
$file = '.code-review/patterns/catalog.json'
$db = Get-Content $file -Raw | ConvertFrom-Json
$db.patterns | Format-Table id, severity, status
```

The following reviews send code to your [configured model](../../README.md#connect-a-model). Review the file list first. For the batch run, use the [sample registry](../../README.md#review-multiple-repositories).

При следующих проверках код отправляется [выбранной модели](../../README.ru.md#подключение-модели). Сначала проверьте список файлов. Для пакетной проверки понадобится [пример реестра](../../README.ru.md#проверка-нескольких-репозиториев).

```powershell
Get-Content ../amber-bay/trails.py
$review = python review.py review ../amber-bay | ConvertFrom-Json
$LASTEXITCODE
$review.complete
$review.parsed.findings | Format-List

$analysis = python review.py analyze ../amber-bay | ConvertFrom-Json
$analysis.findings | Format-List
$analysis.complete

python review.py --registry projects.json batch
$log = Get-ChildItem .code-review/logs/code-review-cron_*.log |
  Sort-Object LastWriteTime -Descending | Select-Object -First 1
$run = Get-Content -LiteralPath $log.FullName -Raw | ConvertFrom-Json
$run.coverage | Format-List status, complete, parts, files_reviewed, incomplete_projects
```

## About the captures · Как сделаны снимки

We ran the CLI and PowerShell against a disposable repository. A local test server supplied fixed Chat Completions replies, including one deliberately cut short. The terminal screenshots replay the commands and standard output in xterm.js with syntax highlighting and extra spacing. Diagnostics on standard error are omitted. Your model's findings may differ.

Команды Code Review и PowerShell выполнялись на временном репозитории. Локальный тестовый сервер имитировал ответы Chat Completions. Один ответ прервали специально. Для снимков команды и стандартный вывод воспроизвели в терминале xterm.js с подсветкой синтаксиса и дополнительными отступами. Диагностика из потока ошибок скрыта. У вашей модели замечания могут отличаться.
