# Kế hoạch phát triển origin-trace

Trạng thái hiện tại là **v0.1.0**: model, validate, impact (evidence/ancestry), CLI `validate | impact | dot`, ví dụ, CI.

Làm **theo thứ tự**. Mỗi giai đoạn gồm một nhánh, một PR, một tag. Giai đoạn chỉ được coi là xong khi mọi mục *Tiêu chí hoàn thành* đều đạt. Gặp chỗ nào mơ hồ thì ghi vào mục *Câu hỏi mở* trong PR, không tự đoán.

---

## Giai đoạn 0: Dọn nền (v0.1.1) — nhánh `chore/foundation`

**Mục tiêu:** định dạng graph được tài liệu hóa và có bản release tải về được.

- `docs/graph-format.md`: mô tả đầy đủ các field trong `graph.json` (artifact, edge, evidence, policy), giá trị hợp lệ của từng enum, ý nghĩa của 3 verdict và 4 loại sự kiện. Kèm một ví dụ nhỏ.
- `.github/workflows/release.yml`: khi push tag `v*`, build bằng `CGO_ENABLED=0` cho linux/darwin/windows × amd64/arm64, nhúng version qua `-ldflags "-X main.version=..."`, đính kèm binary và `checksums.txt` (sha256) vào GitHub Release. Chỉ dùng `go build` và `gh release`, không dùng goreleaser.
- Thêm `CONTRIBUTING.md` ngắn: cách chạy test, quy ước nhánh và commit.

**Tiêu chí hoàn thành:** push tag thử `v0.1.1` thì release có đủ 6 binary và file checksum; `docs/graph-format.md` khớp với struct trong `pkg/lineage/model.go`.

---

## Giai đoạn 1: Import in-toto / SLSA (v0.2.0) — nhánh `feat/intoto-import`

**Mục tiêu:** dựng graph từ attestation thật thay vì viết JSON bằng tay.

**Đầu vào cần hỗ trợ** (xác minh lại từng đặc tả trước khi code):
- in-toto Statement v1 (`_type: https://in-toto.io/Statement/v1`), dạng JSON thuần hoặc JSON Lines (`.jsonl`, mỗi dòng một bản ghi).
- DSSE envelope (`payloadType`, `payload` base64, `signatures[].keyid`) bọc Statement. Ở giai đoạn này **chỉ giải mã, chưa xác minh chữ ký**.
- Predicate SLSA Provenance v1 (`https://slsa.dev/provenance/v1`).

**Quy tắc ánh xạ:**
- Mỗi `subject` trở thành artifact. Ghép với artifact đã có theo digest (ưu tiên `sha256`), không ghép theo tên.
- Mỗi `resolvedDependencies[]` trở thành artifact (nếu chưa có) và một cạnh `dependency → subject`, relation `built_from`.
- Evidence trên cạnh:
  - `execution`: `ref` là đường dẫn file attestation, `signer` là `keyid` đầu tiên của DSSE (nếu có).
  - `integrity`: `from_digest` / `to_digest` lấy từ digest trong attestation.
- Artifact mới tạo có ID ổn định, sinh từ digest, ví dụ `sha256:abcd1234ef56` (12 ký tự hex đầu).

**Phần cần làm:**
- `pkg/ingest/intoto/`: hàm `Parse(r io.Reader) ([]Statement, error)` và `ToGraph(stmts, existing *lineage.Graph) (*lineage.Graph, []lineage.Issue)`.
- Lệnh CLI `origin-trace import intoto <file>... -into graph.json [-o out.json]`. Nếu `-into` chưa tồn tại thì tạo graph mới. Merge phải idempotent: import cùng một file hai lần thì kết quả không đổi.
- Fixture trong `testdata/`: một Statement SLSA hợp lệ, một DSSE envelope, một file `.jsonl` có 2 dòng, và các case lỗi (sai `_type`, base64 hỏng, thiếu digest).
- Ví dụ `examples/slsa-build/` gồm attestation và graph sinh ra.

**Tiêu chí hoàn thành:** chạy `import` với fixture rồi `validate` thì không có lỗi; import 2 lần cho cùng một graph; coverage của `pkg/ingest/intoto` ≥ 80%; README có phần hướng dẫn import.

---

## Giai đoạn 2: Xác minh chữ ký DSSE và trust root (v0.3.0) — nhánh `feat/dsse-verify`

**Mục tiêu:** chỉ những bằng chứng có chữ ký hợp lệ từ khóa đáng tin mới được tính. Đây là cách tách *integrity*, *authenticity* và *trust* như rubric H2 yêu cầu.

**Trust root** là file `trust.json`:
```json
{
  "keys": [
    { "keyid": "ci-runner-2026", "algorithm": "ecdsa-p256-sha256", "public_key_pem": "...", "status": "trusted" },
    { "keyid": "alice-2026", "algorithm": "ed25519", "public_key_pem": "...", "status": "revoked", "revoked_at": "2026-11-01T00:00:00Z" }
  ]
}
```

**Phần cần làm:**
- `pkg/trust/`: load trust root; triển khai DSSE PAE (Pre-Authentication Encoding) đúng theo đặc tả DSSE; xác minh ECDSA P-256 và Ed25519 bằng `crypto/*` của stdlib.
- Thêm vào `lineage.Evidence` field `verification` (omitempty), với các giá trị `unverified | valid | invalid_signature | unknown_key | revoked_key`.
- `import intoto -trust trust.json` ghi kết quả xác minh vào evidence.
- Policy thêm field `require_verified: bool`. Khi bật, evidence không phải `valid` sẽ không được tính và edge chuyển sang `needs_review`.
- Sự kiện `key_revoked` dùng trust root nếu có. Evidence ký **trước** `revoked_at` và evidence ký **sau** phải được ghi chú khác nhau. Nếu attestation không có thời điểm ký thì coi là sau, và ghi rõ giả định đó.
- Test: dùng cặp khóa sinh trong test (`crypto/ecdsa.GenerateKey`, `ed25519.GenerateKey`) để ký fixture lúc chạy test, không commit private key. Phải có case sửa 1 byte payload thì ra `invalid_signature`.

**Tiêu chí hoàn thành:** đủ 5 trạng thái xác minh đều có test; README ghi đúng những gì đã xác minh và chưa xác minh (ví dụ: chưa kiểm tra chuỗi chứng thư X.509 hay Sigstore/Rekor).

---

## Giai đoạn 3: Import OpenLineage (v0.4.0) — nhánh `feat/openlineage-import`

**Mục tiêu:** lấy lineage từ data pipeline (Airflow, Spark, dbt…).

- Đọc OpenLineage `RunEvent` dạng JSON, JSON Lines hoặc mảng JSON. Event của một run là cộng dồn, nên gộp inputs/outputs từ mọi event cùng `runId`. Chỉ run đã có `COMPLETE` mới tạo cạnh; run FAIL/ABORT, run chưa kết thúc và job STREAMING/SERVICE bị bỏ qua kèm cảnh báo.
- Mỗi `inputs[]` / `outputs[]` trở thành artifact. ID là `namespace/name`, `kind: dataset`.
- Mỗi cặp input → output trong cùng một run trở thành một cạnh, relation là `job.namespace/job.name`, evidence là `execution` với `ref` = `run.runId`. Không có `signer`, vì OpenLineage không định nghĩa chữ ký.
- Ghi chú vào README: OpenLineage cho biết job **đã đọc** input chứ không chứng minh input **ảnh hưởng** đến output. Vì vậy cạnh từ OpenLineage không bao giờ sinh ra evidence `influence`.
- Lệnh `origin-trace import openlineage <file>... -into graph.json`. Merge chung graph với in-toto, ghép artifact theo digest qua custom facet `originTrace_digest` (schema tại `docs/facets/originTrace_digest.json`).

**Tiêu chí hoàn thành:** có fixture 2 job nối nhau (A → B → C), import xong `impact` chạy đúng; có test idempotent.

---

## Giai đoạn 4: Import bằng chứng influence (v0.5.0) — nhánh `feat/influence-import`

**Mục tiêu:** đưa kết quả đo ảnh hưởng (ablation, TDA) vào graph theo một định dạng trung lập.

- Định nghĩa `influence-report.json`: `{ "version": "origin-trace/influence-report/v0", "method": "...", "measured_at": "...", "results": [{ "from": "<id|digest>", "to": "<id|digest>", "relation": "...", "score": 0.0-1.0, "ref": "..." }] }` (`relation` tùy chọn, dùng khi có nhiều cạnh). Schema tại `docs/schemas/influence-report.json`, tài liệu hóa trong `docs/graph-format.md`.
- Report có thể ký: bọc làm `predicate` của in-toto Statement v1 (`predicateType` riêng) trong DSSE; import với `-trust` thì xác minh qua `pkg/trust`. Report không ký thì `verification = unsigned`.
- Policy thêm `influence_methods` (chỉ với trigger `influence`): chỉ tính score từ các method được liệt kê, vì score giữa các method không so được.
- Lệnh `origin-trace import influence <file> -into graph.json`. Nếu cạnh chưa tồn tại thì báo lỗi, không tự tạo cạnh mới, vì influence là bằng chứng cho một cạnh đã có chứ không tự sinh ra quan hệ derivation.
- Script mẫu `examples/influence/ablation.py` (Python, không bắt buộc chạy trong CI) minh họa cách sinh report từ việc train lại có và không có một dataset trên một model nhỏ (sklearn). Ghi rõ đây chỉ là minh họa, không phải phương pháp attribution chuẩn.

**Tiêu chí hoàn thành:** import xong thì `impact` với policy `influence` đổi được ít nhất một artifact từ `needs_review` sang `affected` hoặc `cleared` trong ví dụ.

---

## Giai đoạn 5: Benchmark so với baseline (v0.6.0) — nhánh `feat/bench`

**Mục tiêu:** có số liệu để trả lời câu hỏi: cách dùng bằng chứng có tốt hơn duyệt tổ tiên không, và tốt hơn bao nhiêu? Đây là phần "Evaluation / baseline" trong rubric §7.

- `cmd/origin-bench/` (logic trong `pkg/bench/`): sinh DAG ngẫu nhiên có seed cố định, dạng pipeline ML. Ground truth có hai mô hình: `bottleneck` (đúng quy tắc của tool, nên evidence hoàn hảo là cận trên) và `product` (ảnh hưởng suy giảm theo tích). Sweep thêm `p_missing_edge`, `tau` và sweep riêng "trusted-but-lying signer" (ngoài mô hình đe dọa). Metric thêm `false_clear` và min/max/std theo từng graph; thời gian chạy tách ra `timing.csv`. Bổ sung biên an toàn khi clear: evidence có `stderr`, policy có `clear_margin`; chỉ clear khi score + max(clear_margin, 2·stderr) < threshold. Benchmark có sweep `clear_margin` × `noise_sd`. Tham số gồm số node, mật độ, tỉ lệ cạnh có/không có influence, phân phối score. Ground truth: một node là "bị ảnh hưởng thật" khi tồn tại đường đi mà mọi cạnh có score thật ≥ threshold. Evidence quan sát được có nhiễu và có thể thiếu (tham số hóa).
- So sánh 3 chiến lược: `ancestry`, `evidence`, và `evidence` mà coi `needs_review` là affected (bảo thủ). Đo precision, recall, số node cần review thủ công và thời gian chạy.
- Xuất CSV và một bảng Markdown vào `docs/benchmark.md`, kèm lệnh để tái tạo kết quả.
- **Ghi rõ giới hạn:** dữ liệu tổng hợp không thay được ground truth thật bằng retrain.

**Tiêu chí hoàn thành:** chạy lại cùng seed ra cùng số liệu; có test cho generator và cho hàm tính metric.

---

## Giai đoạn 6: (chuyển thành Giai đoạn 14)

Policy kiểu ODRL được hoãn sau Giai đoạn 10–13, nên lấy số Giai đoạn 14 (v0.14.0). Số phiên bản tăng đều theo thứ tự làm: 0.1 → 0.14.

---

## Giai đoạn 7: Re-verify từ ref (v0.7.0) — nhánh `feat/reverify`

Làm trước Giai đoạn 6, nên lấy v0.7.0.

**Mục tiêu:** `verification` trong graph.json chỉ là kết quả đã lưu; ai sửa được graph thì sửa được trạng thái. Giai đoạn này xác minh lại evidence từ chính bản ghi gốc.

- Evidence thêm `source` (đường dẫn file bản ghi, tương đối theo thư mục chứa graph) và `source_digest` (`sha256:` của payload đã ký, hoặc của JSON value nếu bản ghi không bọc DSSE), đều `omitempty`. Importer in-toto và influence ghi hai field này; OpenLineage không có chữ ký nên không ghi.
- Lệnh `origin-trace verify -g graph.json -trust trust.json [-base dir] [-o report.json]`: với mỗi evidence, mở file `source` (chỉ trong `-base`, mặc định thư mục chứa graph; dùng `os.Root` nên `..`, đường dẫn tuyệt đối và symlink ra ngoài đều bị chặn), tìm bản ghi theo `source_digest`, xác minh lại chữ ký, rồi đối chiếu nội dung:
  - **Ràng buộc cạnh:** bản ghi phải sinh ra đúng cạnh chứa evidence (in-toto: digest của dependency và subject khớp hai đầu cạnh; influence: `from`/`to` khớp). Không khớp thì `content_mismatch` với lý do "wrong edge".
  - **Field:** in-toto execution (`builder`, `claimed_at`, `signer`), integrity (`from_digest`, `to_digest`), influence (`score`, `stderr`, `method`, `claimed_at`).
- Kết quả: `ok`, `upgraded`, `status_changed`, `downgraded`, `content_mismatch`, `record_not_found`, `source_missing`, `outside_base`, `unbacked_valid` (ghi `valid` nhưng không có `source`, hoặc `source` không phải file), `skipped`. **Sai lệch** là khi trạng thái lưu mạnh hơn thực tế, hoặc nội dung bị sửa; khi đó exit code là **4**. `-o` chỉ ghi report JSON, không ghi đè graph.
- `impact -trust trust.json -reverify [-base dir]`: phân tích trên bản sao graph với trạng thái vừa xác minh lại. Được nâng `unverified` lên `valid` khi chữ ký thật sự hợp lệ (khác `-trust` chỉ hạ). Nội dung sai hoặc không tìm thấy bản ghi thì coi là `invalid_signature`; không có nguồn thì coi là `unverified`.
- Graph cũ chưa có `source_digest`: evidence in-toto dùng `ref` làm nguồn và thử từng statement trong file.

**Tiêu chí hoàn thành:** graph bị sửa tay (trạng thái `invalid_signature` → `valid`, hoặc score) được phát hiện với exit 4; evidence valid bị chép sang cạnh khác bị phát hiện ("wrong edge"); evidence `valid` không có nguồn bị báo `unbacked_valid`; file nguồn bị xóa hoặc bị sửa được báo; `source` dạng `../` bị chặn; các ví dụ đã ký verify ra exit 0 trong CI.

---

## Giai đoạn 8: Coverage (v0.8.0) — nhánh `feat/coverage`

**Mục tiêu:** `cleared` chỉ có nghĩa trong phạm vi graph; lineage bị thiếu thì tool không biết. Giai đoạn này đo và báo phần graph thiếu bằng chứng.

- Lệnh `origin-trace coverage -g graph.json [-trust trust.json] [-reverify [-base dir]] [-o text|json]`: tỉ lệ và danh sách từng mục cho
  - cạnh chỉ `declared` (hoặc không có evidence);
  - cạnh không có evidence ký hợp lệ (`valid`; `invalid_signature` không bao giờ tính);
  - artifact không có digest;
  - dataset không có version (digest là version; field `version` để cho giai đoạn ID theo version);
  - model không có cạnh vào (dấu hiệu rõ nhất của lineage bị thiếu);
  - model có cạnh vào nhưng không có cạnh nào mang provenance có ký (`execution` ở trạng thái `valid`).
  Chỉ báo cáo, exit 0.
- `impact`: artifact `cleared` mà trên **mọi đường** từ nguồn tới nó có cạnh chỉ `declared` hoặc artifact thiếu digest thì có ghi chú `cleared within an incompletely evidenced graph` (field `caveat`). Graph có model không có cạnh vào thì có note đầu kết quả `N models have no recorded inputs and cannot be evaluated`. Không đổi trạng thái hay exit code.
- README nói rõ `cleared` chỉ có nghĩa trong phạm vi graph.

**Tiêu chí hoàn thành:** `coverage` liệt kê đúng từng loại thiếu sót trên fixture (kể cả model mồ côi); artifact `cleared` có ghi chú khi phạm vi đường đi thiếu bằng chứng và không có khi đủ; note model mồ côi xuất hiện đúng; trạng thái không đổi.

---

## Giai đoạn 9: Case study trên pipeline thật (v0.9.0) — nhánh `feat/case-study`

**Mục tiêu:** kiểm tra tool trên một pipeline ML thật, nhỏ, chạy CPU dưới 1 giờ, với ground truth đo bằng cách chạy lại pipeline chứ không dùng quy tắc max-min của tool.

- Thư mục `case-study/` (Python riêng, `case-study/.venv` tạo bằng `--system-site-packages`, mọi phiên bản ghim trong `requirements.txt`; không thêm dependency cho Go). Fashion-MNIST tải từ zalando, kiểm md5, không commit.
- Pipeline: 6 nguồn (2 train, 1 fine-tune, 1 chỉ eval, 1 chỉ dùng để lọc/dedup, 1 nhỏ và nhiễu) → preprocess → base A, B → fine-tune A' → merge M → distill D → app.
- Lineage thật: OpenLineage events (openlineage-python, FileTransport) và attestation in-toto/SLSA được ký; import bằng chính origin-trace; graph phải `verify` ra exit 0.
- Bằng chứng rẻ: ablation cục bộ 1 seed cho từng cạnh, có `stderr`. Ground truth: chạy lại toàn bộ phần sau mỗi nguồn bị thu hồi với k = 8 seed, so với mức khác nhau do seed; 3 mức affected / not_affected / ambiguous; δ = τ = 0.01 và sweep δ = τ ∈ {0.005, 0.01, 0.02, 0.05} trên cùng GT.
- `case-study/PREDICTIONS.md` được commit trước khi chạy GT; báo cáo so dự đoán với kết quả.
- Báo cáo `docs/case-study.md`: thiết lập, accuracy từng model, kết quả theo từng nguồn, chi phí bằng chứng rẻ so với GT, so với benchmark tổng hợp, Giới hạn.
- CI không chạy pipeline ML; chạy `validate`, `verify` và dựng lại phần đánh giá (chỉ thư viện chuẩn Python) từ file đã commit.

**Tiêu chí hoàn thành:** một lệnh chạy toàn bộ dưới 1 giờ trên laptop; graph verify ra exit 0; CI dựng lại phần đánh giá giống hệt; báo cáo có mục Giới hạn và phần so dự đoán với kết quả.

---

## Giai đoạn 10: Audit report (v0.10.0) — nhánh `feat/audit`

**Hướng:** origin-trace là công cụ tích hợp, kiểm chứng và kiểm toán lineage; influence là tính năng phụ.

- Commit đầu tiên: `import intoto` thêm `-subject-kind` / `-dependency-kind` (mặc định `artifact`, tương thích ngược); bundle `examples/slsa-build` tách thành `preprocess.intoto.jsonl` và `train.intoto.jsonl` (giữ nguyên từng byte, không ký lại) để import với kind đúng.
- Lệnh `origin-trace audit -g graph.json -e <type>:<target> [-trust trust.json [-reverify] [-base dir]] [-mode evidence|ancestry] [-policy ID] [-o md|html|json] [-out file]`: chạy verify (khi có `-trust`), coverage và impact, ra **một** báo cáo cho kiểm toán viên. Logic trong `pkg/audit`.
- Nội dung: đầu vào (đường dẫn như người dùng gõ + sha256, phiên bản tool, thời điểm lấy từ `SOURCE_DATE_EPOCH` nếu có); sự kiện; kết luận ngắn; bảng từng artifact với đường đi, bằng chứng và trạng thái xác minh; caveat coverage; sai lệch từ verify; mục Giới hạn cố định (`cleared` chỉ trong phạm vi graph; influence qua nhiều bước không ghép được; trạng thái đã ghi không phải bằng chứng nếu chưa verify).
- Exit code: 2 sai cách dùng > 1 lỗi > 4 sai lệch verify > 3 có ảnh hưởng > 0. Coverage không ảnh hưởng exit code. Với 3 và 4 báo cáo vẫn được ghi.
- HTML: một file tự chứa, `html/template`, không JavaScript, không tài nguyên ngoài, meta CSP `default-src 'none'; style-src 'unsafe-inline'`, in được. Markdown escape `|`, xuống dòng, backtick và ký tự điều khiển trong ID.
- Ví dụ: `examples/openlineage/audit.{md,html}` (Postgres → model), CI sinh lại và so khác.
- README: verify / coverage / audit lên đầu; influence xuống mục Advanced. Tài liệu `docs/audit.md`.

**Tiêu chí hoàn thành:** golden test cho cả ba định dạng; test escape và CSP; test thứ tự exit code; CI sinh lại báo cáo ví dụ giống hệt.

---

## Giai đoạn 11: ID dataset theo version (v0.11.0) — nhánh `feat/versioned-ids`

Đặc tả: OpenLineage `DatasetVersionDatasetFacet` 1-0-1 (https://openlineage.io/spec/facets/1-0-1/DatasetVersionDatasetFacet.json, đọc ở release 1.55.0): key `version` trong `facets` của dataset, field bắt buộc `datasetVersion` (string).

- OpenLineage: dataset có facet `version` (input lẫn output) được ID `namespace/name@<datasetVersion>`, kèm hai field mới của artifact: `version` và `series` (= `namespace/name`). Không có facet thì giữ `namespace/name`. `datasetVersion` rỗng coi như không có (cảnh báo); hai version khác nhau cho cùng dataset trong một run là lỗi.
- Chống trùng ID: (ns, name `b@c`, không version) và (ns, name `b`, version `c`) cùng ra `ns/b@c`. ID đã có mà series/version khác là lỗi, in cả hai bộ.
- Các version của một bảng chỉ được nhóm theo `series`, **không** có cạnh `version_of` (OpenLineage không ghi version sau dẫn xuất từ version trước). Job đọc `T@v1` ghi `T@v2` tạo cạnh thật, nên bảng tự cập nhật không còn tạo chu trình.
- Sự kiện trên tên bảng (`namespace/name`) áp cho mọi version của bảng; `namespace/name@vX` chỉ áp cho version đó, và version không tồn tại là lỗi (exit 1), không ra kết quả rỗng. Policy có `source` là tên bảng áp cho mọi version.
- Coverage: `datasets_without_version` = dataset không có digest và không có `version`.
- Audit: cột Version; ghi rõ sự kiện trên bảng mở rộng ra những version nào.
- Tương thích ngược (field `omitempty`, graph cũ đọc như trước), idempotent; `examples/openlineage` giữ nguyên từng byte; ví dụ mới `examples/openlineage-versions`.

**Tiêu chí hoàn thành:** test cho facet (có, không, rỗng, sai kiểu), ID trùng, idempotent, graph cũ cộng event mới, bảng tự cập nhật không vòng, mở rộng sự kiện theo bảng/version, version không tồn tại; CI dựng lại ví dụ mới và báo cáo audit giống hệt; ví dụ cũ không đổi.

---

## Giai đoạn 12: Dùng được với công cụ thật (v0.12.0) — nhánh `feat/real-world-join`

Mục tiêu: một pipeline dùng Airflow (OpenLineage) và GitHub Actions (artifact attestation) cho ra một graph nối liền và kiểm chứng được, không cần bước thủ công ngoài tool. Các trở ngại được ghi trong `docs/getting-started.md` (Giai đoạn 11 / chore supply-chain).

1. **Nối OpenLineage ↔ SLSA theo URI khi không có digest** (cờ `-join-by-uri`, mặc định bật). Ghép `namespace` + `name` của dataset thành URI (chỉ với kho dạng file / blob theo quy ước đặt tên của OpenLineage), chuẩn hóa theo RFC 3986 §6.2.2–6.2.3, so với `uri` của subject và `resolvedDependencies`. Hai bên **gộp thành một artifact**, ghi lại bằng field mới `uri` và `name_joins` (`omitempty`). Đây là liên kết theo **tên**, yếu hơn digest: coverage báo riêng, audit ghi "joined by URI (name), not digest". **Không nối** với dataset có version, và không nối khi nhiều artifact trùng URI. Ví dụ cũ được phép đổi byte (thêm `uri`).
2. **Đọc Sigstore bundle trực tiếp** (định dạng mà `gh attestation download` và GitHub API trả về; protobuf-specs v0.5.2, media type `application/vnd.dev.sigstore.bundle.v0.3+json` và các bản cũ), không cần `jq`. Bundle ký keyless (chứng chỉ Fulcio) được ghi `unverified`; `verify` đọc lại được nguồn dạng bundle.
3. **Không thêm dependency** ở giai đoạn này.

**Tiêu chí hoàn thành:** import trực tiếp attestation thật của một release origin-trace; ví dụ nối OpenLineage với SLSA chỉ bằng URI, được coverage và audit đánh dấu là liên kết theo tên; test cho chuẩn hóa URI, nhiều ứng viên, dataset có version, tắt cờ, bundle hỏng, bundle keyless.

---

## Giai đoạn 13: Kiểm chữ ký keyless (v0.13.0) — nhánh `feat/keyless`

- Module Go **riêng** `cmd/origin-trace-keyless` (go.mod riêng, sigstore-go), để module chính vẫn chỉ dùng thư viện chuẩn và SBOM của binary chính không đổi.
- Policy danh tính trong trust root: OIDC issuer, repository, workflow và ref (regexp trên SAN), tùy chọn từ chối self-hosted runner. Trust root Sigstore qua TUF hoặc `trusted_root.json` offline. Kiểm theo digest đã ghi trong graph, không cần file artifact.
- Số liệu đo trước khi quyết (2026-12-01): sigstore-go v1.4.1 cần Go 1.27, liên kết 68 module, chương trình thử 18,0 MB so với origin-trace 5,2 MB; kiểm được attestation thật của v0.11.0 và từ chối file bị sửa.

---

## Giai đoạn 14: Policy kiểu ODRL và xung đột (v0.14.0) — nhánh `feat/odrl`

Trước đây là Giai đoạn 6, rồi 11, 12, 13.

- Import một tập con ODRL 2.2 ở dạng JSON-LD compact: `permission`, `prohibition`, `duty`, `action`, và `constraint` đơn giản. Ánh xạ sang `lineage.Policy` (obligations / restrictions / permissions). Trigger và threshold để trong một extension riêng, có tài liệu.
- Khi một artifact bị nhiều policy chạm tới, thêm báo cáo `origin-trace policies -g graph.json -a <artifact>`: liệt kê policy kế thừa và đánh dấu xung đột (ví dụ một policy cho phép `commercial-use`, policy khác cấm). **Không tự giải xung đột** và không mặc định chọn policy chặt nhất; chỉ báo cáo.

**Tiêu chí hoàn thành:** có fixture xung đột được phát hiện; tài liệu ghi rõ những phần ODRL không hỗ trợ.

---

## Để sau (chưa làm)

- **`import intoto -kind '<glob>=<kind>'`** cho bundle trộn nhiều loại artifact (dataset, model, code trong cùng file). Chỉ làm khi có người dùng cần; hiện tách bundle thành nhiều file là đủ.
- **Source-conditional multi-hop influence:** đo ảnh hưởng của một nguồn lên artifact cách nhiều bước với chi phí thấp, có điều kiện theo nguồn đó. Case study cho thấy điểm theo từng cạnh không ghép được: bỏ một phần input khác bỏ cả input (P2 → B score 1 trong khi câu hỏi là bỏ S6), và ảnh hưởng bị loãng qua merge/distill.
- Influence gián tiếp qua nhiều bước (ví dụ dataset → model distill), hiện report chỉ gắn vào cạnh trực tiếp.
- **Row-fraction scores on dataset edges are not influence**; a small poisoned subset (< τ of rows) can change a model strongly. Consider a rule that only model-level influence measurements may clear.
- **Phương sai seed theo từng bước** cho phép đo có điều kiện (RFC 0001, (d) bước 1): ước lượng phương sai seed từ seed noise của từng bước thay vì từ 2 mẫu, vì 2 seed đã đánh giá thấp stderr của S3 → A' ([kết quả tập phát triển](rfc/0001-dev-results.md)). **Điều kiện:** chỉ thử trên pipeline mới, dự đoán ghi trước; không thử lại trên tập phát triển của case study.
- **Nhiễu loạn giữ khởi tạo chung cho merge** khi đo hệ số suy giảm (RFC 0001, (d) bước 2): thay input của merge bằng bản cùng khởi tạo, vì thay bằng bản của seed khác làm hệ số qua M thành phóng đại (2,6–5,6). **Điều kiện:** chỉ thử trên pipeline mới, dự đoán ghi trước; không thử lại trên tập phát triển của case study.
- OpenLineage: dùng `columnLineage` để ghi chú cạnh (DIRECT/INDIRECT), không dùng để xóa cạnh.
- OpenLineage: `symlinks` (gộp danh tính dataset), `LineageFacet` 1-0-0, `JobEvent` → evidence `declared`, job STREAMING/SERVICE.
- C2PA: đọc output JSON của `c2patool` (ingredient → cạnh) thay vì viết parser C2PA trong Go.
- Xác minh chuỗi X.509 và Sigstore/Rekor.
- Chạy dạng server/API, UI hiển thị graph.

## Việc của người dùng (Claude không tự làm)

- Review và merge PR, tạo tag release.
- Quyết định có thêm dependency hay không.
- Mọi tuyên bố mang tính nghiên cứu trong báo cáo ORIGIN.
