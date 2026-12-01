# CLAUDE.md — origin-trace

Đọc file này trước khi làm bất cứ việc gì trong repo. Kế hoạch chi tiết nằm ở `docs/PLAN.md`.

## Dự án là gì

`origin-trace` là CLI viết bằng Go. Nó phân tích lineage của artifact AI, trong đó mỗi cạnh mang **bằng chứng có kiểu** (`declared`, `integrity`, `execution`, `influence`), rồi tính các artifact dẫn xuất bị ảnh hưởng khi một nguồn bị thu hồi. Đây là **lớp tích hợp** trên các chuẩn có sẵn (in-toto, SLSA, OpenLineage, PROV, ODRL). Nó **không phải chuẩn mới** và không được viết bất cứ thứ gì (README, comment, commit) ngụ ý rằng đây là đóng góp nghiên cứu nền tảng.

## Cấu trúc

```
cmd/origin-trace/   CLI (main.go chỉ parse flag + in kết quả; logic nằm trong pkg/)
pkg/lineage/        data model, parse, validate, index (topo order)
pkg/impact/         phân tích tác động thu hồi (max-min path)
examples/           graph mẫu; mỗi ví dụ phải chạy được trong CI
docs/               PLAN.md, graph-format.md
```

Package mới đặt trong `pkg/<tên>/`, ví dụ `pkg/ingest/intoto`, `pkg/trust`.

## Quy tắc bắt buộc

1. **Chỉ dùng Go standard library.** Muốn thêm dependency phải dừng lại và hỏi người dùng, kèm lý do vì sao stdlib không đủ.
2. **Mỗi giai đoạn trong PLAN.md làm trên một nhánh** (`feat/<tên>`), commit nhỏ, cuối cùng mở một PR. Không push thẳng vào `main`. Không `git push -f`.
3. **Trước khi commit**, các lệnh sau phải pass: `gofmt -l .` (không in ra gì), `go vet ./...`, `go test -race ./...`.
4. **Mọi tính năng mới phải có test**, gồm cả case lỗi. Fixture để trong `testdata/` của package.
5. **Xác minh đặc tả từ nguồn gốc** (in-toto, SLSA, DSSE, OpenLineage, ODRL) trước khi viết parser. Không viết theo trí nhớ. Ghi URL và phiên bản đặc tả vào comment đầu file parser.
6. **Không phá định dạng `graph.json` hiện có.** Field mới phải `omitempty` và tương thích ngược. Nếu buộc phải đổi, tăng `version` và viết code migrate.
7. **Không tuyên bố quá khả năng thật.** Chưa xác minh chữ ký thì không ghi "verified". README phải phản ánh đúng những gì code đang làm.
8. **Exit code của CLI:** 0 = ok, 1 = lỗi, 2 = sai cách dùng, 3 = có ảnh hưởng, 4 = `verify` phát hiện sai lệch giữa graph và bản ghi gốc. Không đổi ý nghĩa các mã này.
9. Cập nhật README và `docs/graph-format.md` trong cùng PR với thay đổi tương ứng.

## Lệnh hay dùng

```sh
make test        # go test -race -cover ./...
make lint        # gofmt + vet
make demo        # chạy ví dụ
go run ./cmd/origin-trace impact -g examples/model-lineage/graph.json -e dataset_right_revoked:D
```

## Commit message

Theo Conventional Commits: `feat:`, `fix:`, `test:`, `docs:`, `refactor:`, `ci:`. Viết tiếng Anh, dòng đầu ≤ 72 ký tự.
