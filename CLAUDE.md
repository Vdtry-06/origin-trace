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
3. **Trước khi commit**, các lệnh sau phải pass: `gofmt -l .` (không in ra gì), `go vet ./...`, `go test -race ./...`.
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
14. **Lệnh shell đơn giản, mỗi lệnh một việc.** Lệnh thay đổi trạng thái git (push, config, update-ref, reset, checkout, switch, restore, stash, rebase, merge, tag, clean, xóa nhánh), lệnh gh ghi lên GitHub (api không phải GET, pr create/edit/comment, release, issue create/comment, workflow run, repo edit) và `rm` đi qua hộp duyệt (`ask` trong `.claude/settings.local.json`) để người dùng xem trước khi chạy, và phải đứng riêng, không gộp với lệnh khác. Commit cục bộ (luôn có ký) không cần duyệt. Không dùng script có `git stash`; không viết hay sửa file trong `.git` trừ khi người dùng duyệt từng lệnh. Không merge PR, không tạo tag.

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
