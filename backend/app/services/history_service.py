from app.database.crud import create_scan_result, get_scan_results

def get_history() -> list:
    return get_scan_results()

def save_history(result: dict):
    create_scan_result(result)
