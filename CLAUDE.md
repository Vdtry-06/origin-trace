# CLAUDE.md — origin-trace

Đọc file này trước khi làm bất cứ việc gì trong repo. Kế hoạch chi tiết nằm ở `docs/PLAN.md`.

## Dự án là gì

`origin-trace` là CLI viết bằng Go: công cụ tích hợp, kiểm chứng và kiểm toán lineage cho artifact AI/ML. Influence là tính năng phụ: benchmark, case study và RFC 0001 cho thấy nó chỉ có lợi trong điều kiện hẹp. Đây là **lớp tích hợp** trên các chuẩn có sẵn (in-toto, SLSA, OpenLineage, PROV, ODRL). Nó **không phải chuẩn mới** và không được viết bất cứ thứ gì (README, comment, commit) ngụ ý rằng đây là đóng góp nghiên cứu nền tảng.

## Cấu trúc

```
cmd/origin-trace/          CLI (main.go, audit.go chỉ parse flag + in kết quả; logic nằm trong pkg/)
cmd/origin-bench/          chạy benchmark tổng hợp, ghi docs/benchmark.md và docs/bench/*.csv
cmd/origin-perf/           đo thời gian và bộ nhớ trên graph tổng hợp, ghi docs/performance.md và docs/perf/runs.csv
pkg/lineage/               data model, parse, validate, index (topo order), digest, chuẩn hóa URI
pkg/impact/                phân tích tác động thu hồi (max-min path)
pkg/ingest/intoto/         import in-toto / SLSA Provenance v1, DSSE, Sigstore bundle
pkg/ingest/openlineage/    import OpenLineage RunEvent (gộp theo run, version facet, nối theo URI)
pkg/ingest/influence/      import influence report (trần hoặc đã ký) vào cạnh có sẵn
pkg/trust/                 trust root (trust.json), xác minh chữ ký DSSE (ECDSA P-256, Ed25519)
pkg/filelock/              khóa file giữa các tiến trình (<graph>.lock) cho import
pkg/reverify/              lệnh verify: đọc lại bản ghi gốc và kiểm lại evidence
pkg/coverage/              những gì graph chưa có bằng chứng
pkg/audit/                 báo cáo audit (Markdown, HTML, JSON) ghép verify + coverage + impact
pkg/bench/                 benchmark tổng hợp so với baseline ancestry
pkg/perf/                  sinh graph tổng hợp có seed và đo từng thao tác trong tiến trình riêng
examples/                  graph mẫu; mỗi ví dụ phải chạy được trong CI
case-study/                pipeline Fashion-MNIST thật (Python), kết quả trong case-study/results/
docs/                      PLAN.md, graph-format.md, tài liệu người dùng, rfc/, schemas/, facets/
```

Package mới đặt trong `pkg/<tên>/`, ví dụ `pkg/ingest/intoto`, `pkg/trust`.

## Quy tắc bắt buộc

1. **Chỉ dùng Go standard library.** Muốn thêm dependency phải dừng lại và hỏi người dùng, kèm lý do vì sao stdlib không đủ.
2. **Mỗi giai đoạn trong PLAN.md làm trên một nhánh** dạng `<loại>/<tên>`, với loại là một trong `feat`, `fix`, `test`, `perf`, `docs`, `release`; commit nhỏ, cuối cùng mở một PR. Không push thẳng vào `main`. Không `git push -f`.
3. **Trước khi commit**, các lệnh sau phải pass: `gofmt -l .` (không in ra gì), `go vet ./...`, `go test -race ./...`. Chỉ commit khi lệnh kiểm tra trả mã thoát 0: chạy kiểm tra, đọc mã thoát của chính nó, rồi mới commit ở bước riêng. Không nối `git commit` (hay `git push`) sau lệnh khác bằng `;`, sau một lệnh in log (`tail`, `echo`, `grep`), hay sau một pipe: mã thoát khi đó là của lệnh in log, không phải của kiểm tra. Lý do: ba lần commit (hai lần cả push) đã lọt qua kiểm tra fail vì cách nối này (2026-12-07, 2026-12-14, 2026-12-22).
4. **Mọi tính năng mới phải có test**, gồm cả case lỗi. Fixture để trong `testdata/` của package.
5. **Xác minh đặc tả từ nguồn gốc** (in-toto, SLSA, DSSE, OpenLineage, ODRL) trước khi viết parser. Không viết theo trí nhớ. Ghi URL và phiên bản đặc tả vào comment đầu file parser.
6. **Không phá định dạng `graph.json` hiện có.** Field mới phải `omitempty` và tương thích ngược. Nếu buộc phải đổi, tăng `version` và viết code migrate.
7. **Không tuyên bố quá khả năng thật.** Chưa xác minh chữ ký thì không ghi "verified". README phải phản ánh đúng những gì code đang làm.
8. **Exit code của CLI:** 0 = ok, 1 = lỗi, 2 = sai cách dùng, 3 = có artifact `affected` hoặc `needs_review`, 4 = `verify` phát hiện sai lệch giữa graph và bản ghi gốc. Không đổi ý nghĩa các mã này.
9. Cập nhật README và `docs/graph-format.md` trong cùng PR với thay đổi tương ứng.
10. **Mỗi giai đoạn phải gửi thiết kế và chờ duyệt trước khi code.** Bản thiết kế (tối đa khoảng 1 trang) gửi người dùng; chưa được duyệt thì không viết code.
11. **Commit có chữ ký** (`git commit -S`).
12. **Trình tự làm việc** theo mục "Cách Claude CLI thực hiện một giai đoạn" trong `docs/PLAN.md`.
13. Trả lời người dùng bằng tiếng Việt; commit message và tài liệu tiếng Anh giữ nguyên tiếng Anh.
14. **Trước khi phát hành: đo lại mọi con số** trích trong release notes, RFC và docs tại đúng commit sẽ tag; đếm theo dữ liệu, không theo thư mục. Lý do: v0.25.0 phát hành với hai số sai (RFC 0002 ghi 106/3.776 ca, đo trước khi hành vi đổi; release notes ghi "9 examples" vì đếm thư mục, thật ra 8 ví dụ có `graph.json`). **So sánh hiệu năng giữa hai bản dùng workflow `perf-compare`** (`.github/workflows/perf-compare.yml`): build cả hai trong cùng một job, chạy xen kẽ A/B, ghi CPU; không so hai lần chạy trên hai runner, vì runner có thể nhận CPU khác (v0.25.0 và v0.26.0 đo verify 1M trên EPYC 9V74 và 9V45).

## Lệnh hay dùng

```sh
make test        # go test -race -cover ./...
make lint        # gofmt + vet
make demo        # chạy ví dụ
go run ./cmd/origin-trace impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D
```

## Commit message

Theo Conventional Commits: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `ci:`. Viết tiếng Anh, dòng đầu ≤ 72 ký tự.

Không thêm dòng `Co-Authored-By:` hay bất kỳ dòng attribution nào khác vào commit message.
