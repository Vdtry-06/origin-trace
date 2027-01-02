# Kế hoạch phát triển origin-trace

Trạng thái hiện tại: Giai đoạn 0–12 đã xong (**v0.12.0**). Từ Giai đoạn 13, mục tiêu là **có người dùng thật**: mỗi giai đoạn phải gỡ một trở ngại cụ thể khiến một đội ML không dùng được tool trên pipeline của họ. Tính năng không gỡ trở ngại nào nằm ở mục *Để sau*, kèm điều kiện để đưa lại vào kế hoạch.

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

## Giai đoạn 6: (hoãn, không gán phiên bản)

Policy kiểu ODRL được chuyển vào mục *Để sau* ở cuối file, không giữ số giai đoạn hay số phiên bản nào. Số phiên bản tăng đều theo thứ tự làm.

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

## Lộ trình tới v1.0 (khóa ngày 2026-12-02)

**Mục tiêu duy nhất:** một đội ML nối được lineage từ bảng warehouse tới model, chạy audit cho một lần thu hồi dataset và hiểu kết quả, **mà không cần người viết tool can thiệp tay**. Giai đoạn nào không phục vụ mục tiêu này thì nằm ở *Để sau*. Roadmap này đã khóa: chỉ được sửa thứ tự hoặc nội dung khi có phản hồi từ pilot, hoặc khi một giai đoạn phát hiện giả định sai.

| GĐ | Phiên bản | Nhánh | Nội dung | Cổng |
|---|---|---|---|---|
| 13 | v0.13.0 | `feat/core-hardening` | Làm chắc core: định dạng, tính tất định, property test, chống đầu độc, xung đột provenance, đo hiệu năng | thiết kế |
| 14 | v0.14.0 | `feat/warehouse-join` | Nối bảng warehouse ↔ attestation, ngữ nghĩa sự kiện bảng / version | thiết kế |
| 15 | v0.15.0 | `feat/predicate` | Sinh predicate SLSA và facet digest, tính digest an toàn | thiết kế |
| 16 | v0.16.0 | `test/e2e` | Kiểm thử đầu-cuối Airflow + dbt + Postgres trong Docker, thay fixture template Postgres bằng event thật | thiết kế |
| 17 | v0.17.0 | `feat/keyless` | Kiểm chữ ký keyless (module riêng, sigstore-go), hợp lệ tại thời điểm ký | thiết kế (dependency đã duyệt 2026-12-03) |
| 18 | v0.18.0 | `feat/github-action` | GitHub Action (có input `keyless: true`), rút gọn README, issue template | thiết kế |
| 19 | v0.19.0 | `feat/pilot-kit` | `stats` không lộ ID, import report, `docs/pilot.md` | thiết kế |
| — | v1.0.0 | `release/v1` | `docs/compatibility.md`, chốt định dạng, getting-started được người ngoài làm thử | người dùng |

Người dùng **bắt đầu tìm pilot sau khi v0.18.0 (GitHub Action) được phát hành**, không chờ tới Giai đoạn 19. Giai đoạn 19 chỉ chuẩn hóa cách thu phản hồi.

**Thứ tự đổi ngày 2026-12-03** (trước đó: 16 GitHub Action, 17 pilot kit, 18 e2e, 19 keyless). Lý do:
- e2e đi trước, để phần nối Postgres của Giai đoạn 14 được kiểm trên event thật (không còn dựa trên template test) trước khi phát hành thêm bề mặt;
- keyless đi trước GitHub Action: `actions/attest` ký keyless (chứng chỉ Sigstore ngắn hạn), nên không có Giai đoạn 17 thì pilot dùng Action chỉ thấy evidence `unverified`.

---

## Cách Claude CLI thực hiện một giai đoạn

Mỗi phiên làm **đúng một giai đoạn**, theo trình tự sau:

1. Đọc `CLAUDE.md`, mục giai đoạn đó trong file này và các tài liệu `docs/` liên quan. Chạy `git switch main && git pull`, rồi tạo nhánh ghi trong bảng.
2. **Kiểm kê trước khi làm.** Liệt kê những gì repo đã có liên quan tới giai đoạn (test, hàm, tài liệu) để không làm lại. Ví dụ: fuzz test đã có ở `pkg/{lineage,trust,ingest/*}`, ghi file nguyên tử đã có (`os.CreateTemp` + `os.Rename` trong `cmd/origin-trace/main.go`), graph đã có field `version: "origin-trace/v0"`.
3. **Xác minh đặc tả từ nguồn** (quy tắc 5 trong CLAUDE.md). Ghi URL, phiên bản và ngày đọc vào comment đầu file. Đặc tả không đọc được, hoặc hai nguồn mâu thuẫn, thì ghi vào thiết kế dưới dạng câu hỏi; không viết theo trí nhớ.
4. **Cổng thiết kế:** trước khi viết code, gửi người dùng bản tóm tắt thiết kế (tối đa khoảng 1 trang) gồm: kết quả kiểm kê, đặc tả đã đọc, thay đổi định dạng `graph.json` (nếu có), lệnh / flag mới, các quyết định đã chọn và lý do, danh sách test, và câu hỏi mở. **Dừng và chờ duyệt.**
5. Sau khi được duyệt: commit nhỏ, **có chữ ký** (`git commit -S`), theo Conventional Commits. Trước mỗi commit chạy `make lint` và `go test -race ./...`. Có ví dụ thì chạy thêm `make demo`.
6. Cập nhật README, `docs/graph-format.md`, tài liệu liên quan và Roadmap trong README ngay trong cùng PR.
7. Push nhánh và mở PR. Mô tả PR có bảng đối chiếu từng *Tiêu chí hoàn thành* (đạt / chưa đạt, kèm lệnh và output làm bằng chứng) và mục *Câu hỏi mở*. CI phải xanh trên cả 3 hệ điều hành.
8. **Dừng.** Không merge, không tạo tag, không bắt đầu giai đoạn tiếp theo.

Phải dừng và hỏi người dùng khi:
- cần thêm dependency, kể cả trong module riêng hay dùng trong CI;
- cần đổi `graph.json` theo cách không tương thích ngược;
- một tiêu chí hoàn thành không đạt được nếu không làm sai tinh thần của giai đoạn;
- phát hiện bug trong hành vi đã phát hành. Trường hợp này mở issue hoặc ghi vào PR, không tự đổi ngữ nghĩa.

## Khi người dùng tạo tag release

- Tag là tag annotated, không phải lightweight:

  ```sh
  git tag -a vX.Y.Z -m vX.Y.Z
  ```

## Sau khi người dùng tạo tag release

Khi người dùng báo đã push tag `vX.Y.Z`, Claude kiểm release trước khi soạn release notes:

1. Chờ workflow `release` xong; kiểm đủ binary, `checksums.txt` khớp, `vcs.modified=false` và `vcs.revision` là commit của tag, SBOM, `gh attestation verify` cả online lẫn offline (`--bundle`).
2. Chạy test action trên release thật, vì workflow này không tự chạy (release tạo bằng `GITHUB_TOKEN` không kích hoạt workflow khác):

   ```sh
   gh workflow run action-release-test.yml --ref vX.Y.Z -f version=vX.Y.Z
   ```

   Phải pass trên cả 3 hệ điều hành, kể cả keyless trên attestation của chính release và các ca phải thất bại.
3. Soạn release notes, gửi người dùng duyệt; đăng bằng `gh release edit` và kiểm trang hiển thị.
4. Mở PR docs **cập nhật SHA và version trong mọi ví dụ sang tag mới**: README, `docs/github-action.md`, `docs/pilot.md`, `docs/getting-started.md` (`TAG=`, output mong đợi của `origin-trace version`, dòng "Part A was last run"), placeholder trong `.github/ISSUE_TEMPLATE/bug.yml`, ví dụ trong mô tả input của `action.yml`, của `action-release-test.yml` và trong thông báo của `action/run.sh`. Tìm bằng `grep` SHA và tag cũ. Phiên bản tối thiểu của action (`MIN_VERSION`, "v0.18.0 or later") giữ nguyên. Kèm số liệu của release nếu tài liệu cần. Workflow `docs-test` chạy các khối lệnh đã đánh dấu (`<!-- doc-test: ... -->`) trên 3 hệ điều hành với release mới nhất, nên sẽ báo lệch cho tới khi PR này đổi `TAG`; PR này phải làm nó xanh lại.
5. Đổi flag và cách dùng trong các trang mà `docs-test` chạy, cũng trong PR bump đó. Docs trên `main` phải chạy được với release mới nhất, nên một release đổi flag hay cách dùng thì phải đổi các trang này sau tag, không phải trong PR tính năng. Các trang là README (quickstart, bảng lệnh), `docs/getting-started.md` và `docs/pilot.md`. Riêng v0.21.0: chuyển ba trang sang `-format <fmt> -o <file>`, và gộp vào PR này bản README viết lại. Bản nháp README gửi người dùng duyệt trước khi mở PR.

---

## Giai đoạn 13: Làm chắc core (v0.13.0) — nhánh `feat/core-hardening`

**Lý do làm trước:** các giai đoạn 14–19 thêm importer và field mới. Nếu tính tất định, tương thích định dạng và các bất biến của impact chưa được khóa bằng test, mỗi giai đoạn sau sẽ phải sửa lại core. Phạm vi giới hạn ở 6 mục dưới đây, không mở rộng thêm.

1. **Phiên bản định dạng.** Graph đã có `version: "origin-trace/v0"`. Cần ghi rõ quy tắc: tool đọc mọi `origin-trace/v0`, và từ chối (exit 1, thông báo rõ) phiên bản major lạ thay vì đọc sai. Field mới luôn `omitempty`. Thêm test đọc graph của **mọi ví dụ trong lịch sử** (lấy bằng `git show <tag>:examples/...` khi viết test, rồi commit vào `testdata/compat/`): graph cũ vẫn validate được và kết quả impact không đổi. Không thêm field `schema_version` thứ hai.
2. **Tất định và idempotent**, tách thành ba mức, mỗi mức ghi rõ đã kiểm hay chưa:
   - *Tính tất định về ngữ nghĩa* (kiểm ở Giai đoạn 13): import hai lần thì `graph.json` giống từng byte; `audit` cùng đầu vào và cùng `SOURCE_DATE_EPOCH` thì ra cùng output ở cả 3 định dạng. Kiểm thứ tự duyệt map ở mọi nơi ghi output.
   - *Không phụ thuộc thứ tự import* (kiểm ở Giai đoạn 13, **so sau khi sắp xếp chuẩn**): import cùng tập file theo thứ tự khác nhau, trong cùng một importer, thì graph giống nhau sau khi sắp xếp artifact, cạnh và evidence; thứ tự byte có thể khác. Giữa các importer khác nhau, thứ tự có thể đổi ID của artifact nối theo URI hoặc theo digest (ID đầu tiên được giữ); ghi vào tài liệu. Kind thì không được đổi theo thứ tự (#56, `kind_assumed`).
   - *Tuần tự hóa chuẩn* (canonical serialization, **chưa làm**, để v1.0): lưu `graph.json` theo thứ tự chuẩn để hai graph bằng nhau thì giống từng byte.
3. **Property test cho impact** (`testing.F` hoặc generator có seed, không thêm dependency), trên graph ngẫu nhiên:
   - thêm evidence không bao giờ đổi một node từ `affected` sang `cleared`, trừ khi policy có trigger `influence` cho phép clear và evidence đó đủ điều kiện clear;
   - bỏ evidence không bao giờ làm số node `cleared` tăng;
   - evidence `invalid_signature` không bao giờ làm kết quả thay đổi so với khi không có nó;
   - chế độ `ancestry` luôn flag một tập lớn hơn hoặc bằng chế độ `evidence` ở dạng bảo thủ (`needs_review` tính là flag).
   Thêm fuzz cho `NormalizeURI` (bất biến: chuẩn hóa hai lần thì như một lần) nếu chưa có.
4. **Test cho tình huống đối kháng**, mỗi tình huống một test có tên rõ:
   - *cleared sai:* graph thiếu một cạnh thật thì `cleared` phải mang caveat và `coverage` phải báo;
   - *đầu độc bằng evidence không tin cậy:* evidence `unverified` hoặc `unknown_key` có score thấp không được clear khi policy `require_verified`;
   - *alias digest:* hai thuật toán digest hoặc hai artifact trùng digest rút gọn 12 ký tự không được gộp sai;
   - *ghi song song:* hai tiến trình `import` cùng ghi một graph. Hiện ghi nguyên tử nhưng người ghi sau thắng, nên mất cập nhật. Thêm khóa file (`<graph>.lock`, tạo bằng `O_EXCL`, có thông báo rõ khi bị khóa, không chờ vô hạn), dùng được trên cả 3 hệ điều hành.
   - *tiến trình chết khi đang giữ khóa:* kill tiến trình `import` (không cho dọn dẹp) ngay trước và ngay sau khi graph mới thay graph cũ. Kiểm: `graph.json` luôn là bản cũ hoặc bản mới đầy đủ, không bao giờ dở dang; khóa còn lại thì lần import sau exit 1, thông báo nêu đường dẫn khóa, pid, hostname, thời điểm và cách tự xóa an toàn. Chạy trên cả 3 hệ điều hành trong CI.
5. **Báo xung đột provenance.** Khi một attestation có chữ ký liệt kê tập dependency của một subject, mà nguồn khác (OpenLineage) khai thêm input cho cùng output đó trong cùng phạm vi, thì báo một mục `provenance_conflicts`: cạnh nào, nguồn nào hỗ trợ, nguồn nào không nhắc tới. Ghi rõ "không nhắc tới" **không** có nghĩa là phủ nhận. Không chọn bên đúng, không xóa cạnh, không đổi trạng thái hay exit code. Hiển thị trong `coverage` và `audit`. Định nghĩa "cùng phạm vi" phải nằm trong bản thiết kế.
6. **Đo hiệu năng** (`cmd/origin-perf`, hoặc `go test -bench` kèm script): graph tổng hợp 1K, 10K, 100K node, thêm 1M nếu máy chạy được trong 10 phút. Mỗi mức đo với 2 mật độ cạnh (thưa khoảng 1,5 cạnh / node, dày khoảng 5 cạnh / node) và có / không có evidence trên mỗi cạnh. Đo đọc / ghi `graph.json`, `validate`, `impact`, `coverage`, `verify` (với evidence ký bằng khóa test) và `import openlineage`. Bộ nhớ đo **peak RSS của tiến trình** (`syscall.Getrusage` trên Linux / macOS; trên Windows thì ghi là chưa đo), không chỉ `runtime.MemStats`. Kết quả ghi vào `docs/performance.md`, kèm cấu hình máy và lệnh tái tạo, **không suy rộng** ra ngoài các mức đã đo. Chỉ tối ưu khi có số liệu trước / sau.

**Tiêu chí hoàn thành:** đủ 6 mục; graph ví dụ của các tag cũ đọc được và ra cùng kết quả; output mọi ví dụ trong CI không đổi byte (trừ khi thêm `provenance_conflicts`, khi đó giải thích trong PR); test khóa file pass trên 3 hệ điều hành; có `docs/performance.md`.

---

## Giai đoạn 14: Nối dataset warehouse (v0.14.0) — nhánh `feat/warehouse-join`

**Trở ngại:** dataset là bảng trong warehouse thì không có digest, và join theo URI ở v0.12 chỉ áp dụng cho kho dạng file / blob. Kết quả là sự kiện thu hồi trên bảng không lan tới model được build bằng in-toto.

**Đặc tả cần đọc:** OpenLineage dataset naming (https://openlineage.io/docs/spec/naming); SLSA Provenance v1 `ResourceDescriptor` (`uri`, `name`, `digest`, `annotations`); `DatasetVersionDatasetFacet` (đã dùng ở Giai đoạn 11).

**Ngữ nghĩa phải chốt trong thiết kế, trước khi code:**
- Artifact cấp bảng `namespace/name` là **định danh phạm vi**, không phải một version.
- Sự kiện trên bảng mở rộng tới **mọi artifact cùng series**, gồm artifact cấp bảng (nếu có) và mọi `@version`.
- Sự kiện trên `@version` chạm tới version đó và **các hậu duệ nối rõ ràng với nó**. Ngoài ra, **mọi hậu duệ của artifact cấp bảng cùng series** (dependency không mang version) nhận `needs_review`, lý do "version không xác định": không được im lặng, cũng không được `cleared`. Không có đường đi từ `@v1` **không** phải là bằng chứng rằng model không dùng `v1`.
- Việc mở rộng phạm vi **không tạo cạnh lineage**. Resolver xử lý việc này độc lập với duyệt graph. Kiểm lại xem logic series ở Giai đoạn 11 (`policiesFor`, `unknownTarget`, chỗ mở rộng sự kiện) đã bao gồm artifact cấp bảng hay chưa.
- Dependency in-toto mang version bằng `annotations["originTrace_datasetVersion"]` (không dùng `origin-trace.dataset_version` như bản kế hoạch đầu: in-toto khuyến nghị tên field mở rộng tránh ký tự `.` và `$`, và khóa này cùng kiểu với facet `originTrace_digest`; chốt khi duyệt thiết kế 2026-12-03). Đây là **quy ước riêng của origin-trace**, không phải field chuẩn của SLSA; ghi rõ như vậy trong `docs/importing.md`. Có annotation thì nối với `namespace/name@version`. Không có annotation thì nối với artifact cấp bảng, và coverage báo `name_joins_without_version`.
- URI của SLSA và `namespace/name` của OpenLineage chỉ được coi là cùng một dataset khi URI tuân **đúng** quy tắc đặt tên OpenLineage cho scheme đó. Nối kiểu này vẫn là nối theo tên, và vẫn được đánh dấu như Giai đoạn 12.

**Phạm vi theo từng connector:**
- **Postgres: bắt buộc**, có fixture từ event thật (xem bên dưới). *Khi duyệt thiết kế (2026-12-03):* repo OpenLineage chỉ có **template test** cho Postgres (run ID là matcher `{{ any(result) }}`), không có event từ lần chạy thật. Fixture của giai đoạn này là template dbt + Postgres đó, chỉ thay placeholder run ID (`pkg/ingest/openlineage/testdata/dbt-postgres/README.md`). Giai đoạn 16 thay bằng event thật.
- MySQL, Snowflake, BigQuery, Redshift: chỉ coi là hỗ trợ khi naming convention đã được xác minh trong tài liệu chính thức **và** có fixture event thật (từ test data của repo OpenLineage, ghi nguồn, commit và license vào `testdata/README.md`). Thiếu một trong hai thì không bật connector đó và ghi vào PR.
- Iceberg, Delta: **không** làm ở giai đoạn này. Ghi vào *Để sau*, kèm điều kiện là có event thật từ integration tương ứng.
- Không viết một bộ chuẩn hóa chung cho mọi scheme rồi kết luận là hỗ trợ tất cả. Mỗi connector có hàm chuẩn hóa và bảng test riêng; chỉ hạ chữ thường những phần đặc tả cho phép.

**Ví dụ:** `examples/warehouse-join/`: bảng Postgres có 2 version (OpenLineage), rồi bước train có attestation không ghi version (ký bằng khóa test), sau đó audit trên bảng. CI dựng lại và so khác.

**Tiêu chí hoàn thành:** **test quan trọng nhất** là SLSA không có version, OpenLineage có `@v1` và `@v2`: sự kiện trên bảng chạm tới model và cả hai version; sự kiện trên `@v1` làm model ở trạng thái `needs_review` (model nối với cấp bảng, không xác định được version nào đã dùng), và audit nêu lý do đó. Ngoài ra có test chuẩn hóa từng connector được bật; có / không có annotation version; version không tồn tại (exit 1); nhiều ứng viên trùng URI thì không nối và có cảnh báo; tắt cờ; ví dụ cũ không đổi byte.

---

## Giai đoạn 15: Sinh predicate và facet (v0.15.0) — nhánh `feat/predicate`

**Trở ngại:** muốn có cạnh dataset → model được ký, người dùng phải tự viết predicate SLSA với `resolvedDependencies`; còn facet `originTrace_digest` do origin-trace định nghĩa thì không có công cụ nào phát ra.

**Đặc tả cần đọc:** SLSA Provenance v1 (bản mới nhất của dòng v1; predicate type `https://slsa.dev/provenance/v1`); input `predicate-type` / `predicate-path` của `actions/attest` (README ở tag mới nhất); `docs/facets/originTrace_digest.json`.

**Phần cần làm:**
- `origin-trace predicate slsa -build-type <uri> -builder <id> -dep <uri>[=sha256:<hex>] ... [-dep-file <path>] [-dataset-version <uri>=<v>] [-started-on t] [-finished-on t] [-o predicate.json]`. Output **chỉ là predicate** (`buildDefinition.buildType`, `buildDefinition.resolvedDependencies`, `runDetails.builder.id`, và `runDetails.metadata` nếu có thời gian), **không phải attestation hoàn chỉnh**: không có subject, không có chữ ký. Help và tài liệu ghi rõ điều này, và chỉ cách đưa predicate vào `actions/attest`.
- `origin-trace facet digest <file>...`: in JSON facet đúng schema.
- **Tính digest an toàn** (`-dep-file` và `facet digest`):
  - đọc theo luồng, không nạp cả file vào bộ nhớ;
  - digest là của **chính các byte đã đọc từ một file descriptor**: mở file một lần, hash từ descriptor đó;
  - so kích thước + mtime (`Stat` trên file handle) trước và sau khi hash; khác nhau thì báo lỗi "file changed while hashing". Đây **chỉ là phát hiện best-effort**: không bảo đảm phát hiện mọi thay đổi đồng thời (ví dụ ghi đè cùng kích thước trong cùng độ phân giải mtime). Ghi giới hạn này trong tài liệu;
  - symlink bị từ chối, trừ khi có `-follow-symlinks`; thư mục và file đặc biệt bị từ chối, kèm gợi ý đóng gói thành tar;
  - digest được ghi ra **từ chính lần đọc đó**, không đọc lại file.
- `integrations/python/origin_trace_facet.py`: một file Python chỉ dùng thư viện chuẩn, tạo facet theo đúng quy tắc trên, kèm test `unittest` chạy trong CI.
- Viết lại `docs/getting-started.md` bước 5–7 để dùng các lệnh mới. Thêm workflow mẫu `examples/github-actions/train.yml` (chỉ để đọc).

*Khi duyệt thiết kế (2026-12-03):*
- Đặc tả đã đọc: SLSA Build Provenance v1.2 (tag `v1.2`, `19e4e2f`), `actions/attest` v4.2.2 (`1e69f48`), in-toto `field_types` (TypeURI, Timestamp UTC "Z"), OpenLineage BaseFacet (`_producer`, `_schemaURL` bắt buộc).
- Predicate **luôn ghi `externalParameters`** (`{}` mặc định, thêm bằng `-param k=v`), vì SLSA ghi trường này là REQUIRED cho Build L1.
- `-dep`: phần sau dấu `=` **cuối cùng** chỉ là digest khi bắt đầu bằng thuật toán được chấp nhận và `:`; còn lại `=` thuộc URI.
- `-dep-file`: `name` là đường dẫn đúng như người dùng gõ, kèm digest; đường dẫn tuyệt đối thì cảnh báo (có thể lộ tên máy hoặc người dùng trong attestation công khai) và gợi ý đường dẫn tương đối.
- Schema facet có phiên bản: `docs/facets/originTrace_digest/1-0-0.json`, không sửa sau khi phát hành; `_schemaURL` trỏ tới file đó trên `main`. File cũ `docs/facets/originTrace_digest.json` được giữ, có ghi chú trỏ sang bản có phiên bản. Go và Python dùng cùng một hằng URL, có test so hai bên.
- `facet digest` luôn in map theo đường dẫn, kể cả khi chỉ có một file.
- Mốc chính sách advisory đổi từ v0.16.0 sang v0.18.0 (PLAN và SECURITY.md), theo thứ tự giai đoạn mới.

**Tiêu chí hoàn thành:** predicate sinh ra, bọc thành Statement trong test, được `import intoto` đọc lại và tạo đúng cạnh (kể cả annotation version → nối `@version` như Giai đoạn 14); facet khớp schema; có test cho file bị sửa trong lúc hash (dùng hook test), symlink, thư mục và file rỗng; test Python chạy trong CI.

---

## Giai đoạn 16: Kiểm thử đầu-cuối với công cụ thật (v0.16.0) — nhánh `test/e2e`

**Mục tiêu:** chứng minh luồng hoàn chỉnh trên công cụ thật thay vì fixture viết tay. Giai đoạn này thay cho "case study quy mô doanh nghiệp" cho tới khi có pilot.

- `e2e/`: `docker compose` gồm Postgres, Airflow (provider OpenLineage, file transport) và dbt-postgres (với integration OpenLineage), mọi image ghim theo digest. Pipeline: nạp bảng nguồn → dbt model → Airflow task xuất dataset → bước "train" (script nhỏ) ký attestation bằng khóa test, dùng `origin-trace predicate slsa` → import → `verify` → `coverage` → `audit` trên bảng nguồn.
- Kiểm: audit ra exit 3 và chạm tới model; các cạnh từ OpenLineage được nối với attestation (theo URI Postgres của Giai đoạn 14); `verify` ra exit 0.
- Ba ca âm tính, trên cùng pipeline:
  - attestation bị sửa sau khi ký: `verify` exit 4;
  - event OpenLineage thiếu version: `needs_review` hoặc caveat đúng như ngữ nghĩa Giai đoạn 14;
  - URI trùng nhiều ứng viên, hoặc không đủ điều kiện join: không gộp, có cảnh báo.
- **Các ca thật phải kiểm**, mỗi ca là một bảng hoặc job trong pipeline e2e. Với mỗi ca không nối được, cảnh báo phải nói rõ vì sao (không chỉ "skipped"):
  - host viết hoa trong namespace;
  - cổng tùy chỉnh (khác 5432);
  - schema hoặc table viết hoa (identifier có quote);
  - namespace khác quy ước (ví dụ thiếu cổng, hoặc dạng do integration tự đặt);
  - tên bảng có ký tự đặc biệt (`.`, `-`, `$`, dấu cách, ký tự ngoài ASCII trong identifier có quote);
  - job đọc bảng mà không gửi version facet.
- Event OpenLineage thật thu được được commit vào `pkg/ingest/openlineage/testdata/real/` (ghi phiên bản Airflow, dbt và provider), để test thường dùng làm fixture.
- **Bộ nhớ:** Docker Desktop trên Windows chạy trong WSL và dùng chung giới hạn RAM của WSL (hiện 3,8 GiB). Có thể phải nâng `memory` trong `.wslconfig` trước khi chạy; ghi mức đã dùng vào tài liệu e2e. Không chạy e2e trong lúc đo hiệu năng.
- Workflow riêng `.github/workflows/e2e.yml`: chạy tay và hằng tuần, **không** nằm trong CI chính. Image Docker và package Python của e2e không thuộc dependency của module Go, nhưng vẫn phải liệt kê trong thiết kế để người dùng duyệt.

*Khi duyệt thiết kế (2026-12-03):* chạy trên GitHub Actions thay cho `docker compose` trên máy (Postgres là service container ghim digest; Airflow và dbt cài bằng pip từ lock ghim sha256); trigger `workflow_dispatch`, hằng tuần và `pull_request` lọc theo `e2e/**`, không phải check bắt buộc; `airflow dags test` có phát event (đã thử). Wheel `dbt-core-experimental-parser` lấy từ GitHub Releases của dbt-labs, hash đối chiếu với `assets.json` trong sdist. Ca "nhiều ứng viên" là ca dựng. Bổ sung: ca host viết hoa kiểm trọn chuỗi (phát hiện #54, sửa ở v0.15.1, thêm metric `datasets_same_name_different_namespace`); ca predicate bỏ sót input (provenance_conflicts); tiêu chí thời gian đo trên runner (khoảng 2 phút). Phát hiện thêm: thứ tự import quyết định kind của model (#56); parser SQL của Airflow không báo output với `"Sales"."Orders"` và `Raw.Orders_Unquoted`. Để sau: sinh `-dep` từ event OpenLineage cùng run (mất tính độc lập của hai nguồn); job tay với phiên bản mới nhất khi có pilot.

**Tiêu chí hoàn thành:** `make e2e` chạy từ đầu đến cuối dưới 15 phút trên laptop; workflow e2e xanh; có fixture thật được commit; fixture Postgres của Giai đoạn 14 (template test của OpenLineage, `pkg/ingest/openlineage/testdata/dbt-postgres/`) được thay bằng event thật từ e2e, và tài liệu không còn ghi Postgres dựa trên template; `docs/getting-started.md` trỏ tới e2e như ví dụ đầy đủ.


---

## Giai đoạn 17: Kiểm chữ ký keyless (v0.17.0) — nhánh `feat/keyless`

**Dependency đã được duyệt (2026-12-03):** `sigstore-go`, **chỉ** trong module riêng `cmd/origin-trace-keyless`. Module chính vẫn chỉ dùng thư viện chuẩn và SBOM của binary chính không đổi. Thiết kế vẫn phải được duyệt trước khi code, và mọi dependency khác (kể cả gián tiếp ngoài cây của sigstore-go) vẫn phải hỏi.

**Vì sao trước GitHub Action:** `actions/attest` ký keyless, nên không có giai đoạn này thì pilot chỉ thấy `unverified`.

- Module Go **riêng** `cmd/origin-trace-keyless` (go.mod riêng, sigstore-go). Module chính vẫn chỉ dùng thư viện chuẩn, và SBOM của binary chính không đổi (CI so sánh).
- Policy danh tính trong trust root: OIDC issuer, repository, workflow và ref (regexp trên SAN), tùy chọn từ chối self-hosted runner. Trust root Sigstore lấy qua TUF, hoặc `trusted_root.json` offline. Kiểm theo digest đã ghi trong graph, không cần file artifact.
- **Tách ba câu hỏi** trong kết quả, thay vì một trạng thái gộp:
  1. chữ ký có hợp lệ về mặt mật mã không;
  2. danh tính có khớp policy tin cậy không;
  3. chữ ký có hợp lệ **tại thời điểm ký** không (dựa trên timestamp từ Rekor hoặc TSA).
  Áp dụng cả cho khóa thường: khóa bị thu hồi **sau** thời điểm ký đã được chứng thực sẽ có trạng thái riêng (ví dụ `valid_at_signing_revoked_now`). Mặc định policy vẫn bảo thủ, tức tính như `revoked_key`; chỉ policy ghi rõ cho phép mới chấp nhận. Chữ ký không có timestamp đáng tin thì không bao giờ được hưởng ngoại lệ này. Trạng thái mới được thêm theo cách tương thích ngược (Giai đoạn 13, mục 1).
- Kết quả ghi theo mô hình `verification` hiện có, để `verify`, `coverage` và `audit` của core dùng được. Core gặp evidence keyless thì gợi ý chạy `origin-trace-keyless` thay vì ghi `valid`.
- Release build thêm binary thứ hai, có checksum, SBOM và provenance riêng. Input `keyless: true` của GitHub Action thuộc Giai đoạn 18.
- Số liệu đo trước khi quyết (2026-12-01): sigstore-go v1.4.1 cần Go 1.27, liên kết 68 module, chương trình thử 18,0 MB so với origin-trace 5,2 MB.

**Tiêu chí hoàn thành:** attestation thật của v0.11.1 hoặc v0.12.0 ra `valid` với policy đúng; từ chối khi sai repo, sai workflow, sai ref hoặc file bị sửa; test offline với `trusted_root.json` đã commit; có test cho khóa bị thu hồi trước / sau thời điểm ký, và cho trường hợp không có timestamp.

*Khi duyệt thiết kế (2026-12-03):* ba câu hỏi ghi riêng trên evidence (`checks.signature`, `checks.identity`, `signed_at` chỉ từ timestamp Rekor/TSA đã kiểm; `claimed_at` không bao giờ tính); trạng thái mới `identity_mismatch` và `valid_at_signing_revoked_now`. Bổ sung: identity có thể ghim `source_repository_id` và `source_repository_owner_id` (so khớp chính xác, docs khuyên dùng để chống chiếm tên repo); keyless không có timestamp là `invalid_signature` với `checks.signature: unverifiable_no_timestamp`. Trả lời câu hỏi mở: bản v0.16.0 trở về trước từ chối graph có field/trạng thái mới (ghi release notes); core `verify` ghi `needs_keyless`, exit 0, còn `impact`/`audit -reverify` tính là `unverified` kèm ghi chú; `-tuf` chỉ lấy instance public-good, instance của GitHub dùng `-trusted-root`; chỉ phát hành binary, không hỗ trợ `go install`; `revocation_reason: compromised | rotated` (mặc định compromised), ngoại lệ chỉ khi policy `accept_signed_before_revocation` **và** reason là rotated; CI không có osv-scanner nên thêm govulncheck ghim phiên bản cho cả hai module. Đo lại khi xong: binary keyless liên kết 69 module, khoảng 28,5 MB; CI so danh sách module (`modules.txt`) và kiểm binary chính không liên kết module nào.


---

## Giai đoạn 18: GitHub Action (v0.18.0) — nhánh `feat/github-action`

**Trở ngại:** muốn thử tool phải tải binary, kiểm checksum và tự viết bước CI.

**Phần cần làm:**
- `action.yml` (composite action ở gốc repo), với các input `version` (ghim, ví dụ `v0.18.0`), `binary-path` (tùy chọn, dùng binary có sẵn thay cho bản tải về), `graph`, `event`, `trust`, `reverify`, `base`, `fail-on`.
- Khi tải release, action phải kiểm `checksums.txt` **và** `gh attestation verify <binary> --repo Vdtry-06/origin-trace --signer-workflow <đường dẫn release.yml>` (kiểm lại tên flag trong tài liệu `gh` hiện hành), tức là ràng buộc đúng binary, đúng repository và đúng workflow phát hành. Thất bại bất kỳ bước nào thì dừng.
- Input `keyless: true`: tải thêm binary `origin-trace-keyless` của cùng release (kiểm checksum và attestation như binary chính) và dùng nó để kiểm chữ ký keyless (Giai đoạn 17) trước khi chạy audit.
- Ánh xạ exit code:

  | `fail-on` | exit 3 (affected) | exit 4 (discrepancy) | exit 1 / 2 |
  |---|---|---|---|
  | `discrepancy` (mặc định) | không fail | fail | fail |
  | `affected` | fail | fail | fail |
  | `never` | không fail | không fail | fail |

- Ghi Markdown của audit vào `$GITHUB_STEP_SUMMARY`, và upload `audit.html` + `audit.json` làm artifact.
- **Kiểm thử ở hai tầng:**
  1. `.github/workflows/action-test.yml` chạy trên mọi PR: build binary từ commit hiện tại, gọi `uses: ./` với `binary-path`, kiểm đủ 3 giá trị `fail-on` trên `examples/openlineage` (có thêm graph bị sửa để ra exit 4);
  2. `.github/workflows/action-release-test.yml` chạy khi có release và chạy tay: tải binary của release thật, kiểm cả trường hợp version sai và checksum sai.
- Rút gọn README: phần đầu chỉ còn vấn đề, sơ đồ, cài đặt, quickstart và GitHub Action. Mục "What it is, and what it is not" chuyển sang `docs/limits.md`; README giữ 3 dòng tóm tắt kèm link. **Không xóa** nội dung nào. Câu định vị dùng: "Verifiable lineage for AI systems. Know what your AI depends on — and what the evidence shows."
- `.github/ISSUE_TEMPLATE/bug.yml` và `integration.yml` (hỏi: orchestrator, kho dữ liệu, cách build model, đã ký attestation hay chưa).

**Tiêu chí hoàn thành:** `action-test.yml` xanh, đúng bảng ánh xạ ở mọi ô; `keyless: true` cho `valid` trên attestation thật của chính release; PR đối chiếu được rằng README không mất câu nào; có hai issue template.

*Khi duyệt thiết kế (2026-12-04):* `actions/upload-artifact` được duyệt (ghim SHA), kèm input `upload-artifact` (mặc định `true`). `keyless: true` cùng `reverify: true` là lỗi cách dùng; thông báo nói vì sao và nên dùng gì. Kiểm attestation offline bằng bundle đính kèm release (`--bundle`, không cần token), thêm `--source-ref refs/tags/<version>` và `--deny-self-hosted-runners`. Thiếu `gh` trên runner thì dừng với thông báo rõ, không bao giờ bỏ qua bước kiểm; docs ghi yêu cầu này. README và ví dụ ghim action theo SHA kèm comment tag, và luôn ghi `version`. `action-test` chạy trên mọi PR (không lọc đường dẫn), ma trận `fail-on` × exit chỉ trên Linux, và là required check (cập nhật ruleset sau khi merge: GET, diff, người dùng xem, rồi PUT); `action-release-test` (3 hệ điều hành, release thật) không bắt buộc. Marketplace để sau (xem *Để sau*).


---

## Giai đoạn 19: Bộ công cụ pilot (v0.19.0) — nhánh `feat/pilot-kit`

**Trở ngại:** đội pilot không thể gửi `graph.json` (chứa tên bảng, tên model nội bộ), nên không biết tool hỏng ở đâu trên pipeline thật.

- `import ... -report import-report.json` (tùy chọn): ghi số bản ghi đọc được, số cạnh và artifact tạo mới / gộp, và số bản ghi bị bỏ qua theo lý do (run FAIL, chưa COMPLETE, STREAMING, URI trùng nhiều ứng viên…). Report **không chứa ID**.
- `origin-trace stats -g graph.json [-trust trust.json] [-import-report f]...`: chỉ in số đếm (artifact theo kind; cạnh theo loại evidence, theo trạng thái xác minh và theo cách nối digest / URI / tên; các tỉ lệ coverage; số xung đột provenance; phiên bản tool). Số bản ghi bị bỏ qua **chỉ** lấy từ import report. Không có report thì field đó là `null`, không được suy đoán. Output JSON có schema ổn định.
- Test bảo đảm output của `stats` và của import report không chứa chuỗi nào lấy từ ID, tên, URI hay namespace đầu vào (fuzz với ID ngẫu nhiên).
- **Giới hạn ghi rõ trong tài liệu:** `stats` và import report **không phải ẩn danh hóa tuyệt đối** (số đếm vẫn có thể tiết lộ quy mô hay cấu trúc pipeline); người dùng tự xem report trước khi chia sẻ. Tool **không gửi gì lên mạng**. Nội dung thông báo lỗi của parser (có thể chứa dữ liệu đầu vào) **không** được đưa vào import report, chỉ đưa loại lỗi và số đếm.
- `docs/pilot.md`: checklist pilot 1 tuần và mẫu phản hồi.

**Tiêu chí hoàn thành:** test rò rỉ pass; `null` đúng khi không có report; checklist chạy được trên `examples/warehouse-join`.

*Khi duyệt thiết kế (2026-12-04):* chỉ bắt buộc người chạy audit không phải tác giả origin-trace; phiếu hỏi thêm (không bắt buộc) người đó có dựng pipeline/graph không. `stats` chỉ xuất JSON có thụt lề. Report không ghi digest của graph. `docs/pilot.md` hướng dẫn đếm bỏ sót: trước audit, đội tự liệt kê các model biết là đã dùng dataset (tài liệu, config training, hỏi người làm) kèm mức chắc chắn, rồi so với kết quả audit; phiếu có cột mức chắc chắn. Phản hồi gửi riêng tư qua email (địa chỉ trong SECURITY.md); issue công khai chỉ khi đội đồng ý; ghi rõ `stats` vẫn lộ quy mô và cấu trúc.

---

## v1.0.0 — nhánh `release/v1`

- Bản đầu, chưa phải cam kết semver, là `docs/stability.md`. `docs/compatibility.md`: cam kết semver cho định dạng `graph.json` (`origin-trace/v0` → `v1`, có hàm migrate nếu cần), cho tên lệnh và flag của CLI, cho ý nghĩa exit code, cho schema JSON output của `audit`, `coverage`, `verify` và `stats`. Ghi rõ những gì **không** được cam kết (ví dụ văn bản Markdown / HTML).
- **Đã giải quyết ở v0.22.0 (graph format v1).** Graph ghi `origin-trace/v1`, đọc cả v0; lệnh `migrate` chuyển v0 sang v1. Đổi `version` của graph thành `origin-trace/v1` chỉ khi có thay đổi phải chốt; nếu không thì ghi rõ rằng v0 chính là định dạng của bản 1.0.
- **Tuần tự hóa chuẩn (canonical serialization).** Giai đoạn 13 kiểm tính tất định về ngữ nghĩa và việc không phụ thuộc thứ tự import (sau khi sắp xếp chuẩn), nhưng chưa làm mức này. **Câu hỏi phải trả lời trước v1.0: có lưu graph theo thứ tự chuẩn không** (artifact, cạnh và evidence được sắp xếp)? Hiện thứ tự byte theo thứ tự đầu vào, nên import cùng tập file theo thứ tự khác nhau chỉ cho graph giống nhau sau khi sắp xếp. Đổi sang thứ tự chuẩn sẽ làm mọi graph ví dụ đổi byte.
- **Đã giải quyết ở v0.22.0 (graph format v1).** **ID không phụ thuộc thứ tự import?** Khi một dataset OpenLineage nối với artifact in-toto (theo digest hoặc URI), artifact giữ ID nó có trước: `namespace/name` hay `sha256:…` tùy thứ tự import. Lineage và kind như nhau (#56), ID thì khác. **Câu hỏi phải trả lời trước v1.0: có thống nhất ID không phụ thuộc thứ tự import không** (ví dụ luôn ưu tiên ID theo digest), và nếu có thì migrate graph cũ thế nào?
- Cân nhắc field `importer` (omitempty) trên evidence để không phải suy ra loại nguồn (dùng cho `provenance_conflicts`); graph cũ vẫn dùng quy tắc suy luận của Giai đoạn 13.
- **Người dùng** nhờ ít nhất một người ngoài dự án làm theo `docs/getting-started.md` từ đầu, ghi lại chỗ vướng; Claude sửa tài liệu theo phản hồi đó.

**Tiêu chí go/no-go:** ít nhất **một pilot chạy thành công toàn bộ use case thu hồi dataset** (warehouse → model → audit) trên pipeline của họ, có biên bản ghi kết quả và giới hạn. Chưa có thì không phát hành v1.0.

**Tiêu chí hoàn thành:** có compatibility.md; có test bảo vệ từng cam kết (exit code, tên flag, schema output); có biên bản làm thử getting-started của người ngoài (trong PR); đạt tiêu chí go/no-go ở trên.

---

## Việc chờ (theo thứ tự)

0. **Đã phát hành ở v0.27.0 (2026-12-24, `cc51c12`), cả mục này; việc kế tiếp là mục 1.** **v0.27.0, [#126](https://github.com/Vdtry-06/origin-trace/issues/126): một run nêu hai phiên bản của một dataset** (thiết kế đã duyệt, phương án B), hai PR:
   - PR A (`fix/run-two-versions`): giữ cạnh tới mọi phiên bản, trong một lần import hay nhiều lần như nhau; lỗi `openlineage_run_dataset_two_versions` thành cảnh báo, nêu loại event và `eventTime` của mỗi phiên bản lần import này đọc, "recorded by an earlier import" cho phiên bản cũ; digest ở một event và `datasetVersion` ở event khác là hai phiên bản; coverage `runs_with_two_versions`; audit báo trong Limitations; `from_datasets`/`to_datasets` ghi run đã nêu artifact dưới tên dataset nào khi artifact là phiên bản của hơn một dataset (điền bù chỉ vào field trống, từ graph trước lần import), thiếu field thì tính mọi series, `not_recorded`. Property test giới hạn theo #136.
   - PR B (`feat/two-versions-cap`, base main sau khi merge PR A #137), Q5: cạnh mà bản ghi `execution`/`integrity` duy nhất là event của run tự mâu thuẫn được tối đa `needs_review` (không chặn `cleared`); gỡ bằng bản ghi `execution`/`integrity` được tính, của run hoàn tất, không mâu thuẫn; gap kind `two_versions` khi phiên bản có digest, `not_ranked` khi không; mô hình gap và `genLeverageCase`; tính chất 5 trong `docs/properties.md`, `propagation.md`, `limits.md`. Bản ghi điền bù vào place của `not_accepted` là run riêng (ref theo cạnh), không chung một run; điền bù `version_unknown`/`by_name` làm run nêu thêm phiên bản thì tính trên bản sao graph (giới hạn không cục bộ).
   - Cũng vào v0.27.0, không ra v0.26.2: [#140](https://github.com/Vdtry-06/origin-trace/issues/140), bảng gap hứa `cleared` cho finding mà chính bản điền bù giữ `needs_review` (một cạnh được làm `cleared`, một cạnh `cleared` khác được nâng lên). Release notes v0.27.0 ghi rõ v0.25.0–v0.26.1 bị ảnh hưởng. Trước khi merge: perf-compare main với nhánh sửa cho BenchmarkRankGaps 1M (influence và use), 3 lượt. Sau khi merge: gộp main vào PR B, ghim seed 6021 của `TestPropertyGapLeverageScoped`.
   - Cũng vào v0.27.0: [#142](https://github.com/Vdtry-06/origin-trace/issues/142), gap `by_name` có nhóm nằm trên một phiên bản trong graph lặp lại gap `version_unknown` của phiên bản đó và cùng run (một câu hỏi, đếm hai lần; action `by_name` đòi bản ghi của writer không cần). Sửa: không đưa ra gap `by_name` trong trường hợp đó; ghim seed 42905, 84506 bằng fixture; test import kiểm action `version_unknown` còn lại đủ để settle. Release notes v0.27.0 ghi v0.25.0–v0.26.1 bị ảnh hưởng.
1. [#136](https://github.com/Vdtry-06/origin-trace/issues/136): import không đối chiếu một run qua các lần import (START `src1→out1` và COMPLETE `src2→out2`: một file cho 4 cạnh complete, hai lần import cho 2 cạnh, một cạnh giữ `no_end` mãi). Hai hướng: cập nhật tại chỗ (đụng nguyên tắc "import chỉ thêm") hoặc lưu event của run trong graph và suy ra cạnh (đổi định dạng, vẫn chỉ thêm). Viết RFC 0006 trước khi code. RFC 0006 phải cho `verify` đọc lại được evidence OpenLineage, gồm `from_datasets`/`to_datasets` (hiện `verify` báo `skipped`: evidence OpenLineage không ký, không lưu nguồn).
   - **Đã phát hành ở v0.27.1 (2026-12-27, `771c3b3`); việc kế tiếp lúc đó là v0.27.2.** **v0.27.1** (trước mục này): import ghi lại cạnh không chắc nằm trên chu trình (`left_out_edges`) thay vì bỏ, nên graph không phụ thuộc thứ tự import; impact tính chúng tối đa `needs_review`. Gap không được xếp hạng khi graph có cạnh như vậy, hoặc khi bản điền làm import để ra một cạnh như vậy.
   - **Đã phát hành ở v0.27.2 (2026-12-30, `09d0a90`), cùng hai advisory [GHSA-9f5p-vqh3-pf2m](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-9f5p-vqh3-pf2m) và [GHSA-mxjj-f28x-qf6m](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-mxjj-f28x-qf6m).** **v0.27.2** (ngay sau v0.27.1): influence và `verify`, theo một thiết kế chung được rà trước khi viết mã (tách khỏi [#160](https://github.com/Vdtry-06/origin-trace/pull/160)): khóa của số đo (phần gộp cạnh của #162) và của các bản ghi trong cùng một file attestation khi import gộp hai cạnh, khóa của bản ghi từ hai file attestation import bằng cùng một đường dẫn (cùng `ref`), giá trị mà `from`/`to` của report được khớp, và cách `verify`, `-reverify` tra lại số đo. Mô tả đầy đủ về `ref` của attestation và về bản ghi trên các cạnh được gộp viết ở đây, cùng với mã, và được kiểm bằng property test, không bằng rà câu chữ. **Đã làm trên nhánh `fix/influence-verify`:** import giữ mọi bản ghi, không bản nào thay bản nào; influence chỉ làm `cleared` khi mọi số đo trên cạnh cùng dưới ngưỡng và không số đo nào có lần kiểm thất bại (cũng giải quyết [#119](https://github.com/Vdtry-06/origin-trace/issues/119), theo hướng `needs_review`); kết quả kiểm lại nằm ở trường mới `recheck`, không ghi đè kết quả lúc import; import và `verify` dùng chung một cách tìm artifact. [#170](https://github.com/Vdtry-06/origin-trace/issues/170) (`docs/pilot.md` đòi v0.27.1 trở lên) sửa cùng PR.
   - **Đã phát hành ở v0.27.3 (2027-01-01, `9d57cc9`), cùng advisory [GHSA-4w4p-7g7q-frv3](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-4w4p-7g7q-frv3).** **v0.27.3** (ngay sau v0.27.2, trước PR hiệu năng): một bản ghi nối hai artifact thành một, hay lặp lại một tên, chỉ làm kết quả thận trọng hơn. Cạnh có hai đầu thành một được giữ trong `left_out_edges`; artifact có nhiều khóa không được `cleared` bằng influence; nguồn không chắc là nguồn cũng là finding; policy áp dụng theo artifact ([identity](identity.md#a-join-can-be-wrong)). Để sau: bằng chứng influence ghi digest đã đo, để quy tắc hẹp hơn; xếp hạng gap khi `left_out_edges` chỉ có cạnh tự nối.
   - **Đã phát hành ở v0.27.4 (2027-01-01, `1282ca6`), cùng advisory [GHSA-2rr3-wmq7-v77p](https://github.com/Vdtry-06/origin-trace/security/advisories/GHSA-2rr3-wmq7-v77p).** **v0.27.4**: import giữ mọi bước được ghi, kể cả khi hai đầu là một artifact ngay trong một bản ghi (bản sao, bảng cập nhật tại chỗ): cạnh nằm trong `left_out_edges`. Bảng gap của đồ thị chỉ có cạnh tự nối chưa được xếp hạng; làm cùng v0.28.0.
   - **Case study 2** (thiết kế: nhánh `feat/case-study-2`; pipeline và ground truth: `feat/case-study-2-pipeline`; ký, import, chấm điểm và báo cáo: `feat/case-study-2-analysis`; đóng băng code và job đo: `feat/case-study-2-measure`; không gắn phiên bản): pipeline nhỏ chạy bằng Airflow và dbt thật, ground truth độc lập với công cụ; hỏi có artifact bị ảnh hưởng nào bị bỏ sót không, và lấp gap có cho đúng kết quả đã dự đoán không. Thiết kế và dự đoán commit trước khi đo: [`case-study-2/DESIGN.md`](../case-study-2/DESIGN.md), [`case-study-2/PREDICTIONS.md`](../case-study-2/PREDICTIONS.md). Vào bài báo chỉ khi kết quả merge trước 2027-01-20.
   - **v0.28.0**, mô hình bản điền của gap cho đúng với import: xếp hạng lại các gap mà v0.27.1 để ở *Not ranked* vì `left_out_edges`; [#156](https://github.com/Vdtry-06/origin-trace/issues/156) (hứa kết quả cho bản ghi mà import từ chối vì chu trình), [#157](https://github.com/Vdtry-06/origin-trace/issues/157) (`unverified` hứa `affected` nhưng attestation nằm trên cạnh không có số đo), [#158](https://github.com/Vdtry-06/origin-trace/issues/158) (`unverified` hứa `affected` cho input không có digest).
   - [#161](https://github.com/Vdtry-06/origin-trace/issues/161), chỉ tài liệu, làm cùng v0.28.0: hai câu trong `docs/importing.md` và văn bản usage còn nói chỉ run hoàn tất mới tạo cạnh (sai từ v0.20.0).
   - [#162](https://github.com/Vdtry-06/origin-trace/issues/162), v0.28.0: influence report và thứ tự import. Từ v0.27.2 hai số đo cùng `method` và `ref` đều được giữ, nên không còn phụ thuộc thứ tự. Còn lại: tên mà hai artifact cùng có, và thiếu `relation` khi có hai cạnh; hiện chỉ ghi điều kiện vào tài liệu.
   - **Đã sửa trong PR hiệu năng sau v0.27.4 ([#206](https://github.com/Vdtry-06/origin-trace/pull/206)):** [#175](https://github.com/Vdtry-06/origin-trace/issues/175), một gap `by_name` cần đếm chính xác làm xếp hạng gap mất khoảng 50 s ở 100K node, và `-gaps-exact` không chặn được; có từ trước v0.27.2. `BenchmarkRankGapsExact` không còn giới hạn 100K node (`exactMaxNodes`).
   - Import báo khi bản ghi nhập lại bằng một bản đã có mà lần kiểm sau (`recheck`) không xác nhận được: nay import vẫn in `valid=1` và graph không đổi; chỉ hành động của gap trong `audit` và `docs/verification.md` nói điều này. Thêm một mã issue, làm cùng v0.28.0.
   - [#176](https://github.com/Vdtry-06/origin-trace/issues/176), v0.28.0: câu trong hành động của gap nêu các bản ghi mà lần kiểm sau không xác nhận: một ca thiếu, hai ca thừa, chi phí khi rất nhiều quan hệ nối cùng hai artifact, và một chỗ dùng từ. Không đổi trạng thái hay thứ hạng.
   - [#178](https://github.com/Vdtry-06/origin-trace/issues/178), v0.28.0: gap `influence_missing` trên cạnh có số đo mà lần kiểm không xác nhận thì không được xếp hạng, dù một số đo mới từ ngưỡng trở lên làm cạnh `affected`; báo cáo hứa ít hơn import cho.
   - **Đã xong, vào `main` trước v0.27.3 ([#194](https://github.com/Vdtry-06/origin-trace/pull/194)):** [#177](https://github.com/Vdtry-06/origin-trace/issues/177), lệnh fail vẫn xanh vì nối vào `tee` mà không có `pipefail`. Chỉ bước trong `bench.yml` bị lỗi này; job `keyless` của `ci.yml` vốn đã chạy bằng `bash`, nên dòng thêm ở đó không đổi gì.
   - **Đã sửa trong [#206](https://github.com/Vdtry-06/origin-trace/pull/206):** [#190](https://github.com/Vdtry-06/origin-trace/issues/190), `modules.sh` che lỗi của `go list` ở nền tảng cuối cùng.
   - [#195](https://github.com/Vdtry-06/origin-trace/issues/195), v0.28.0: `verify` báo report không có kết quả cho cạnh, trong khi chữ trong report nay chỉ hai artifact. Mã thoát 4 đúng, chỉ sai câu giải thích; có từ trước v0.27.3.
   - [#199](https://github.com/Vdtry-06/origin-trace/issues/199), v0.28.0: `import openlineage` ghi nhiều object khác nhau thành một artifact khi tên chỉ khác một dấu `/` ở đầu hay cuối, hoặc chỉ khác cách mã hóa phần trăm; số đo trên object này có thể làm `cleared` cho object kia. Có từ trước v0.27.3. Cần thiết kế trước: tách ra thì mất những chỗ nối đúng và đổi ID artifact.
   - [#207](https://github.com/Vdtry-06/origin-trace/issues/207), v0.28.0: bảng gap của `audit` có thể ghi sai cạnh ở cột *Where* cho gap `not_accepted`, khi phiên bản của bảng cũng có cạnh từ cùng bước. Số đếm, hành động và trạng thái vẫn đúng.
   - [#208](https://github.com/Vdtry-06/origin-trace/issues/208), v0.28.0: với graph viết tay, thứ tự bản ghi có thể đổi gap được gợi ý và đường đi ví dụ. Graph do import ghi luôn được sắp xếp nên không bị. Khi chưa sửa: thêm một câu vào `docs/audit.md`.
   - Bộ nhớ, v0.28.0: giải mã `graph.json` không qua bản sao của decoder, và index theo số thứ tự artifact: chỉ còn một map từ ID sang số, thay cho các map giữ bản sao artifact và danh sách cạnh theo ID. Thiết kế nằm trong mô tả PR, rà một vòng trước khi viết mã; output không được đổi.
   - Sau v0.27.3: bằng chứng influence ghi lại digest nào đã được đo (`from_digest`, `to_digest`), để số đo có thể lại làm sạch cạnh có đầu mang nhiều khóa (`several_keys`) khi đúng khóa đã được đo. Cần thiết kế trước, vì đổi định dạng graph.
   - **v0.29** (sau khi nộp FSE, 2027-01-24):
     - Chuẩn hóa tên dataset theo naming spec của OpenLineage cho nhiều kho hơn: MySQL trước, rồi BigQuery và Snowflake. MySQL không chờ gì ở Airflow: naming spec đã định nghĩa tên MySQL. Mỗi kho một normalizer kèm test, viết theo đúng chữ của naming spec, không theo trí nhớ.
     - `origin-trace-record` bằng Go (RFC 0007, chưa viết).
     - Pilot là việc của người dùng, không phải của autopilot.
2. Quyết định có đổi thuật toán gợi ý của `-gaps-k` không. Không tìm cận xấp xỉ: greedy không có cận hằng số, vì các khoảng trống bổ trợ nhau nên hàm mục tiêu không submodular (phản ví dụ và số đo: RFC 0002, mục *Greedy, measured*). Các hướng đã đo bên cạnh greedy: nhìn trước theo cặp, vét cạn có giới hạn số tổ hợp.
3. Pin provider OpenLineage của e2e chính: không đổi trước khi PR [apache/airflow#78991](https://github.com/apache/airflow/pull/78991) được merge và có bản phát hành provider chứa nó. Kết quả so provider 2.21.2 với commit d131b19 nằm ở `e2e/provider-names`.
4. Báo cáo HTML: bảng Findings tràn ngang ở 700px và khi in (đã có từ trước v0.26.1, khác bảng gap). Sửa ở bản sau, kiểm bằng ảnh chụp ở 700px và bản in.
   - Digest dài trong cột Action của bảng gap: digest 64 ký tự xuống dòng nhiều lần, một hàng cao khoảng 15 dòng ở 1300px. Ví dụ hướng sửa: rút gọn khi hiển thị, để bản đầy đủ trong `title`. Markdown và JSON giữ bản đầy đủ.
   - Cột Where của gap và cột Version của finding chỉ ghi dataset đầu tiên khi một phiên bản thuộc nhiều dataset mà run nêu hai phiên bản (action thì đã nêu đủ). Muốn sửa phải đổi `at.artifact` trong JSON, vốn là một ID duy nhất, nên để bản sau.

## Để sau (chỉ đưa lại khi đủ điều kiện)

| Việc | Điều kiện |
|---|---|
| **Một** integration AI-metadata: MLflow (đọc JSON từ REST API bằng thư viện chuẩn) **hoặc** Hugging Face Hub (đọc JSON từ `/api/models`; `siblings[].lfs.sha256` chỉ là digest của từng file, không phải của cả repo) | Sau v1.0, chọn theo nhu cầu của pilot; chỉ làm một cái |
| Sigstore model signing (repo `sigstore/model-transparency`), field `attestations` trên artifact | Sau keyless, và có pilot ký model; thiết kế schema phải được duyệt trước |
| CycloneDX ML-BOM (1.6 / 1.7, ưu tiên 1.7 cho fixture; không giả định mọi quan hệ nằm trong `modelCard`) | Có pilot đã sinh ML-BOM |
| Iceberg / Delta | Có event thật từ integration tương ứng |
| Nối bảng MySQL, Snowflake, BigQuery, Redshift (Giai đoạn 14 chỉ bật Postgres) | Naming đã xác minh (đã đọc 2026-12-03, bản docs 1.55.0) **và** có fixture event từ test data của repo OpenLineage hoặc từ lần chạy thật; mỗi connector một hàm chuẩn hóa và bảng test |
| OpenLineage đầy đủ: `columnLineage` (ghi chú DIRECT/INDIRECT, không xóa cạnh), `JobEvent` → `declared`, `symlinks`, job STREAMING/SERVICE; `import intoto -kind '<glob>=<kind>'` | Gặp trong event thật của pilot hoặc e2e |
| Influence nguồn → đích (influence report v1 `kind: source`, theo RFC 0001 §4; chỉ ghi nhận số đo người dùng cung cấp, không phải phương pháp đo mới); quy tắc tỉ lệ dòng không được dùng để clear | Có người dùng có số đo nguồn → đích thật |
| ODRL: import một tập con ODRL 2.2 ở dạng JSON-LD compact (`permission`, `prohibition`, `duty`, `action`, `constraint` đơn giản), ánh xạ sang `lineage.Policy`; lệnh `origin-trace policies -g graph.json -a <artifact>` liệt kê policy kế thừa và đánh dấu xung đột (ví dụ một policy cho phép `commercial-use`, policy khác cấm). **Chỉ báo xung đột, không tự giải** và không mặc định chọn policy chặt nhất | Có pilot cần biểu diễn policy bằng ODRL |
| Phương sai seed theo từng bước cho phép đo có điều kiện (RFC 0001, (d) bước 1): ước lượng phương sai seed từ seed noise của từng bước thay vì từ 2 mẫu, vì 2 seed đã đánh giá thấp stderr của S3 → A' ([kết quả tập phát triển](rfc/0001-dev-results.md)) | Chỉ thử trên pipeline mới, dự đoán ghi trước; không thử lại trên tập phát triển của case study |
| Nhiễu loạn giữ khởi tạo chung cho merge khi đo hệ số suy giảm (RFC 0001, (d) bước 2): thay input của merge bằng bản cùng khởi tạo, vì thay bằng bản của seed khác làm hệ số qua M thành phóng đại (2,6–5,6) | Chỉ thử trên pipeline mới, dự đoán ghi trước; không thử lại trên tập phát triển của case study |
| C2PA qua JSON của `c2patool` | Có pilot làm nội dung sinh ra cần truy nguồn |
| Partition lineage | Có pilot cần thu hồi ở mức partition |
| Server / API đọc file, có job bất đồng bộ; UI xem graph và báo cáo | Sau v1.0, khi pilot yêu cầu |
| X.509 chain ngoài Sigstore | Có pilot dùng PKI nội bộ |
| Tag riêng cho module `cmd/origin-trace-keyless` (để `go install` được) | Có người dùng cần cài bằng `go install` thay vì binary phát hành |
| Metric coverage cho xung đột kind (hai kind khai rõ khác nhau trên một artifact; hiện chỉ là cảnh báo lúc import, giữ kind cũ, exit 0) | Pilot gặp xung đột kind |
| Đăng action lên GitHub Marketplace. Yêu cầu hiện hành ([publish in GitHub Marketplace](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace), đọc 2026-12-04): repo public, đúng một file `action.yml` ở gốc, `name` duy nhất (không trùng action đã đăng, tên user/tổ chức hay danh mục), bật 2FA, chấp nhận GitHub Marketplace Developer Agreement, đăng qua một release. Repo riêng cho action và repo không có workflow chỉ là **khuyến nghị** ("only includes the metadata file, code, and files necessary for the action"), không phải điều kiện. `branding` là tùy chọn (metadata syntax) | Sau pilot đầu tiên, hoặc 1–2 tuần sau v0.18.0, tùy cái nào đến trước; quyết định lúc đó có tách repo riêng hay không |
| Lỗi truy vết 1.6 (review độc lập tại v0.19.1, chưa sửa): một số đo influence của **một** run làm cả cạnh thành `cleared`, dù cạnh còn evidence của run khác cùng đọc input đó; số đo chỉ nói về output của run đã đo | Thiết kế format v1 (gắn số đo với run / phiên bản output), hoặc pilot gặp |
| **Đã giải quyết ở v0.22.0 (graph format v1).** Alias version phụ thuộc thứ tự import (có từ v0.11, review lần 3 của #78, issue #80): graph có `ns/t@1` (digest D). Run 1 ghi `ns/t@2` không facet, run 2 đọc `ns/t@2` với facet D: import lỗi. Thứ tự ngược lại thì `ns/t@2` thành alias của `ns/t@1` và import chạy được (`alias()` trong pkg/ingest/openlineage/graph.go) | Thiết kế format v1 (ID không phụ thuộc thứ tự import) |
| **Đã giải quyết ở v0.22.0 (graph format v1).** Một version là hai artifact (cảnh báo `version_in_two_artifacts`, review lần 3 và review cuối của #78): sự kiện trên `ns/T@5` chỉ tới artifact mang ID đó. Đã thử cho `Resolve("series@version")` trả mọi artifact cùng (series, version) rồi rút lại: policy gắn vào một artifact anh em làm sự kiện trên artifact kia thành not reached, vì `policySources` chỉ khởi từ `p.Source` và default-use bị tắt | Làm cùng lúc: `Resolve` theo series@version, `policySources` dùng `sameVersion`, và ghi chú `AliasOf` (alias trỏ tới một artifact, không phải mọi artifact của version) |
| `stats` đếm `name_joins` có `source` `in-toto` (location do `import intoto` tạo nhận digest theo URI, từ v0.20.0) vào nhóm "other" (review cuối của #78, mức thấp) | Thêm nhóm `in-toto` cho `name_joins` trong stats và schema của stats, cùng một bản phát hành |
| `Resolve` theo ID dạng digest (ví dụ `d3`) không thêm alias của artifact đó, khác với khi tra theo tên (review cuối của #78, mức thấp) | Làm cùng mục `Resolve` theo series@version ở trên |
| **Đã giải quyết ở v0.22.0 (graph format v1).** Dependency file/object không digest (lỗi truy vết 1.2 phần file): rút khỏi v0.20.0 sau review của #78. Location có ID trùng ID dataset OpenLineage cùng URI, hai importer hiểu khác nhau (gốc của F5, P2, F1–F3 review cuối, 91/2000 chuỗi ngẫu nhiên). Code đã thử giữ ở nhánh `archive/file-uri-by-name` | Làm cùng thiết kế B (ID không phụ thuộc thứ tự import): location và dataset OpenLineage cần ID tách biệt hoặc một quy tắc nối chung cho hai importer; property test `TestPropertyByNameNeverLosesLineage` phải giữ 0 vi phạm khi bộ sinh có dependency file theo URI |
| **Đã giải quyết ở v0.22.0 (graph format v1).** Bảng warehouse do in-toto ghi theo tên trước không nhận digest của facet OpenLineage (`digest_not_recorded`), còn bảng do OpenLineage tạo trước thì nhận; có từ v0.14. Ghim ở `TestKnownBug_TableNamedFirstTakesNoFacetDigest` | Quyết định một quy tắc cho cả hai thứ tự (bảng không version không bao giờ nhận digest, hoặc luôn nhận), cùng thiết kế B; khi đó bỏ hạn chế "không facet trên bảng" trong bộ sinh của property test |
| Import OpenLineage theo luồng (không đọc toàn bộ event vào bộ nhớ) | Có pilot với file event cỡ này (1M node mật độ 5, khoảng 0.5 GB, OOM ở 3.8 GiB theo [performance.md](performance.md)) |
| **Đã giải quyết ở #97.** `verify` chậm ở graph lớn (đo trong #82, [perf notes](perf/notes.md)): `(*verifier).check` quét tuyến tính mọi statement của file cho mỗi evidence và sao chép nguyên `intoto.Statement` mỗi vòng, nên thời gian tăng theo số evidence × số statement. Ở 100K node mật độ 1.5 có chữ ký, cùng một binary dao động 5–9 phút. Hướng sửa: index statement của mỗi file theo ref (và digest) một lần, duyệt bằng con trỏ | Có pilot verify graph cỡ này, hoặc khi đụng vào `pkg/reverify` |
| Cache graph đã giải mã: lưu graph dạng `encoding/gob` cạnh file, khóa bằng sha256 của `graph.json`. Digest khớp thì nạp cache, bỏ bước giải mã JSON; graph đổi thì digest đổi và cache tự mất hiệu lực. Sau #97, giải mã JSON là phần tuần tự lớn nhất của các lệnh đọc graph | Số đo hoặc pilot cho thấy thời gian nạp graph là trở ngại |
| Tối ưu số settles của gợi ý gap: chỉ tính `impact` trên bản sao graph khi các gap được chọn tương tác (cùng run, bản ghi sao chép, hai phía một nhóm `by_name`), hoặc khi có gap đổi verdict của một cạnh; các trường hợp còn lại dùng kết quả các lượt duyệt của mô hình. Hiện luôn tính trên bản sao (RFC 0002 §7, sửa đổi 2026-12-22): ở 100K node xếp hạng gap tốn 3,2 lần `impact` (trigger use), 8,0 lần với hai policy. Test import (`TestPropertyGapsByImport`) phải tiếp tục kiểm mọi gợi ý | Làm cùng RFC 0005 (công thức gap, phải xử lý ca không đơn điệu), hoặc khi số đo/pilot cho thấy chi phí xếp hạng gap là trở ngại |
| Audit nhiều sự kiện trong một lần duyệt graph (bit-parallel: 64 nguồn mỗi lượt) | Pilot cần kiểm hàng loạt sự kiện thu hồi |
| Bằng chứng đến muộn, mâu thuẫn hoặc thay thế, cần RFC riêng, chưa code. (a) Mâu thuẫn: một version nhận hai digest; giữ cả hai, đánh dấu xung đột để coverage và audit báo, thay vì chặn import như hiện nay. (b) Thay thế: một bản ghi có version thay output không version của cùng run. Hiện import thêm version cạnh nơi chốn, nên lấp `version_unknown` chỉ xác nhận được, và nơi chốn vẫn là finding (RFC 0002 §11). Cả hai cần một quy tắc cho biết bản ghi nào thay bản ghi nào; đó cũng là điều kiện để "nếu bác bỏ" áp dụng được cho các loại khoảng trống chỉ xác nhận | Số đo hoặc pilot gặp một trong hai trường hợp |
| Nhánh nghiên cứu influence (không chặn 1.0): influence qua nhiều tầng có điều kiện theo nguồn, so sánh ancestry, max-min, product và source-conditional; thí nghiệm có ngưỡng khóa trước khi chạy, trên nhiều pipeline, với ground truth độc lập với giả định của thuật toán | Nhánh nghiên cứu riêng; không phải điều kiện của 1.0. Thiết kế thí nghiệm (ngưỡng, pipeline, nguồn ground truth) được duyệt trước khi chạy |

## Không làm

- Backend PostgreSQL, multi-tenancy, phân quyền theo tổ chức: vượt sức một người làm và kéo theo nhiều dependency.
- Nhiều integration MLOps cùng lúc (MLflow, Kubeflow, DVC, Feast, Hugging Face): tối đa một cái, sau v1.0.
- Mọi câu chữ ngụ ý graph là *bằng chứng* (kiểu "prove why"): graph là bản ghi lại bằng chứng, có giới hạn của nó.
- Mở rộng thành provenance tổng quát ("Universal Provenance": software supply chain, lineage doanh nghiệp, forensics, tài chính, sản xuất). Chỉ thêm một domain khi pilot cần và nó phục vụ trực tiếp câu hỏi thu hồi; GUAC, Marquez và DataHub đã phục vụ các domain đó.
- Biểu diễn hoặc phân tích 3D trong lõi. Nếu báo cáo khó đọc khi graph lớn, cải thiện báo cáo 2D.
- Nối danh tính theo điểm hoặc ngưỡng xác suất (fuzzy/probabilistic matching, kiểu "ECIR"): trái nguyên tắc "nghi ngờ thì không nối". Danh tính chỉ dựa trên khóa cứng: digest, version, ID nơi chốn.
- Lan truyền tăng dần có trạng thái lưu giữa các lần chạy (kiểu "IEAP"): CLI tính lại từ đầu, impact đã chỉ duyệt vùng ảnh hưởng, và điểm nghẽn là giải mã JSON (xem cache graph ở *Để sau*). Chỉ xem lại nếu có chế độ dịch vụ cập nhật liên tục.

## Việc của người dùng (Claude không tự làm)

- Duyệt thiết kế của từng giai đoạn; review và merge PR; tạo tag release.
- Quyết định có thêm dependency hay không (Giai đoạn 16 với image Docker và package Python của e2e). `sigstore-go` cho Giai đoạn 17 đã được duyệt ngày 2026-12-03, chỉ trong module riêng.
- Tìm 2–3 đội pilot **sau v0.18.0** (GitHub Action); chuyển phản hồi thành issue; sắp xếp lại *Để sau* theo phản hồi.
- Nhờ người ngoài làm thử getting-started cho v1.0.
- Từ v0.18.0 (bản pilot bắt đầu dùng; trước đây ghi v0.16.0, đổi theo thứ tự mới): lỗi khiến dữ liệu không tin cậy làm sai kết quả verify/coverage/audit đi qua GitHub private security advisory trước, công khai sau khi có bản sửa.
- Mọi tuyên bố mang tính nghiên cứu trong báo cáo ORIGIN.