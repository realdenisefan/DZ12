#!/usr/bin/env python3
from pathlib import Path
import sys
import pandas as pd
import matplotlib.pyplot as plt
from textwrap import shorten

def load_connections(path: Path) -> pd.DataFrame:
    if not path.exists():
        print("Файл не найден:", path)
        sys.exit(1)

    df = pd.read_csv(path)

    if df.empty:
        print(f"{path} пуст. Нет данных для построения.")
        sys.exit(0)

    # Убедимся в наличии нужных столбцов
    needed = ['src','sport','dst','dport','proto','count']
    for col in needed:
        if col not in df.columns:
            df[col] = '' if col != 'count' else 1

    # Приведение типов / заполнение
    for col in ['src','sport','dst','dport','proto']:
        df[col] = df[col].fillna('').astype(str)

    df['count'] = pd.to_numeric(df['count'], errors='coerce').fillna(1).astype(int)

    # Формирование читаемой строки потока, заменяем пустые порты на '-'
    sport = df['sport'].replace('', '-')
    dport = df['dport'].replace('', '-')
    df['flow_full'] = df['src'] + ':' + sport + ' -> ' + df['dst'] + ':' + dport + ' (' + df['proto'] + ')'

    return df

def plot_top_flows(df: pd.DataFrame, top_n:int=10, out_dir:Path=Path('plots')):
    out_dir.mkdir(exist_ok=True, parents=True)
    top = df.sort_values(by='count', ascending=False).head(top_n).copy()
    if top.empty:
        print("Нет строк для построения графика (top пуст).")
        sys.exit(0)

    # Ограничиваем длину подписи, чтобы не ломать график
    top['flow_label'] = top['flow_full'].apply(lambda s: shorten(s, width=80, placeholder='…'))

    # Поворот порядка для горизонтального barh (чтобы самый большой сверху)
    top = top.iloc[::-1]

    fig, ax = plt.subplots(figsize=(12, 6))
    bars = ax.barh(top['flow_label'], top['count'])
    ax.set_xlabel('Count')
    ax.set_title(f'Top {len(top)} flows by packet count')
    ax.invert_yaxis()

    # Подписи с числами справа от баров
    for b in bars:
        w = b.get_width()
        ax.text(w + max(1, w*0.01), b.get_y() + b.get_height()/2,
                f'{int(w)}', va='center', fontsize=9)

    plt.tight_layout()
    out_png = out_dir / 'top_flows.png'
    fig.savefig(out_png)
    plt.close(fig)

    # Сохраняем CSV с топом
    out_csv = out_dir / 'top_flows.csv'
    top.to_csv(out_csv, index=False)

    print("Plot saved to", out_png)
    print("Top flows CSV saved to", out_csv)


def main():
    csv_path = Path('outputs') / 'connections.csv'
    df = load_connections(csv_path)
    plot_top_flows(df, top_n=10, out_dir=Path('plots'))

if __name__ == '__main__':
    main()