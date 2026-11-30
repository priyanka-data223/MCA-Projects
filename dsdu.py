def slice_file(file_path, parts=1):  # Default to 1 slice
    with open(file_path, "rb") as f:
        data = f.read()
    size = len(data)
    if parts <= 0:
        parts = 1  # Avoid zero or negative slices
    part_size = size // parts
    slices = []
    for i in range(parts):
        start = i * part_size
        end = start + part_size if i < parts - 1 else size
        slice_data = data[start:end]
        slice_name = f"slice_{i+1}.bin"
        with open(slice_name, "wb") as sf:
            sf.write(slice_data)
        slices.append(slice_name)
        print(f"Saved {slice_name} size={len(slice_data)} bytes")
    return slices

if __name__ == "__main__":
    path = input("Enter file path to slice: ")
    # Ask for the number of slices
    parts = int(input("Enter how many slices you want (default 1): ") or 1)
    slice_file(path, parts)
