from pathlib import Path
import sys
import pandas as pd
import matplotlib.pyplot as plt

def build_plot():
    csv_file = Path("outputs/dns_queries.csv")

    if not csv_file.exists():
        print("Файл не найден:", csv_file)
        sys.exit(1)

    data = pd.read_csv(csv_file)

    if data.shape[0] == 0:
        print("Файл пустой — DNS-запросы отсутствуют.")
        sys.exit(0)

    if "timestamp" not in data.columns:
        print("Столбец 'timestamp' отсутствует.")
        sys.exit(1)

    # Преобразование timestamp
    data["timestamp"] = pd.to_datetime(data["timestamp"], errors="coerce")
    data = data.dropna(subset=["timestamp"])

    if data.empty:
        print("Нет корректных временных значений.")
        sys.exit(0)

    # Сортировка по времени
    data = data.sort_values("timestamp")

    # Устанавливаем timestamp как индекс
    data = data.set_index("timestamp")

    # Агрегация через resample
    summary = data.resample("1min").size()

    output_dir = Path("plots")
    output_dir.mkdir(exist_ok=True)

    plt.figure(figsize=(11, 4))
    plt.plot(summary.index, summary.values)
    plt.title("DNS Queries Per Minute")
    plt.xlabel("Time")
    plt.ylabel("Query Count")
    plt.xticks(rotation=45)
    plt.tight_layout()

    output_path = output_dir / "dns_over_time.png"
    plt.savefig(output_path)
    plt.close()

    print("График сохранён:", output_path)


if __name__ == "__main__":
    build_plot()