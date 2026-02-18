"""
CLI principal do VulnManager
"""
import typer
from pathlib import Path
from datetime import datetime
from rich.console import Console
from rich.table import Table

from app.core.database import SessionLocal
from app.services.scan_processor import ScanProcessor
from app.services.file_parser import FileParser
from app.repositories.vulnerability_repo import VulnerabilityRepository
from app.repositories.scan_repo import ScanRepository
from app.utils.logger import logger

app = typer.Typer(
    name="VulnManager",
    help="Sistema de Gestão de Vulnerabilidades - Nessus Scans",
    add_completion=False
)
console = Console()


@app.command()
def process_scan(
    file_path: str = typer.Argument(..., help="Caminho do arquivo Excel (.xlsx) do scan Nessus"),
    date: str = typer.Option(None, "--date", help="Data do scan no formato YYYY-MM-DD")
):
    """
    Processa um arquivo de scan do Nessus e salva no banco de dados.
    
    Exemplo:
        python -m app.main process-scan scan_nessus.xlsx --date 2025-12-30
    """
    # Valida se o arquivo existe
    file = Path(file_path)
    if not file.exists():
        console.print(f"[red]❌ Erro: Arquivo não encontrado: {file_path}[/red]")
        raise typer.Exit(code=1)
    
    # Parse da data
    scan_date = None
    if date:
        try:
            scan_date = datetime.strptime(date, "%Y-%m-%d")
        except ValueError:
            console.print(f"[red]❌ Erro: Data inválida. Use o formato YYYY-MM-DD[/red]")
            raise typer.Exit(code=1)
    
    # Inicializa dependências
    db = SessionLocal()
    try:
        file_parser = FileParser()
        vuln_repo = VulnerabilityRepository(db)
        scan_repo = ScanRepository(db)
        
        # Cria o processador com argumentos posicionais
        processor = ScanProcessor(file_parser, vuln_repo, scan_repo)
        
        console.print(f"[cyan]🚀 Iniciando processamento do scan...[/cyan]")
        console.print(f"[cyan]📄 Arquivo: {file_path}[/cyan]")
        if scan_date:
            console.print(f"[cyan]📅 Data: {scan_date.strftime('%Y-%m-%d')}[/cyan]")
        
        # Processa o scan
        processor.process(str(file), scan_date)
        
        console.print(f"[green]✅ Scan processado com sucesso![/green]")
        console.print(f"[green]💾 Dados salvos no banco de dados[/green]")
        
    except Exception as e:
        logger.error(f"Erro ao processar scan: {e}", exc_info=True)
        console.print(f"[red]❌ Erro ao processar scan: {e}[/red]")
        raise typer.Exit(code=1)
    finally:
        db.close()


@app.command()
def list_scans():
    """
    Lista todos os scans processados no sistema.
    
    Exemplo:
        python -m app.main list-scans
    """
    db = SessionLocal()
    try:
        scan_repo = ScanRepository(db)
        scans = scan_repo.get_all()
        
        if not scans:
            console.print("[yellow]⚠️  Nenhum scan encontrado no banco de dados.[/yellow]")
            return
        
        # Cria tabela
        table = Table(
            title="📋 Scans Processados",
            show_header=True,
            header_style="bold cyan",
            show_lines=True
        )
        table.add_column("ID", justify="right", style="cyan", width=6)
        table.add_column("Data do Scan", style="magenta", width=18)
        table.add_column("Arquivo", style="green")
        table.add_column("Total", justify="right", width=8)
        table.add_column("Novas", justify="right", style="yellow", width=8)
        table.add_column("Corrigidas", justify="right", style="green", width=10)
        table.add_column("Reabertas", justify="right", style="red", width=10)
        
        for scan in scans:
            table.add_row(
                str(scan.id),
                scan.scan_date.strftime("%Y-%m-%d %H:%M"),
                scan.filename,
                str(scan.total_vulns),
                str(scan.new_vulns),
                str(scan.fixed_vulns),
                str(scan.reopened_vulns)
            )
        
        console.print(table)
        console.print(f"\n[cyan]Total de scans: {len(scans)}[/cyan]")
        
    except Exception as e:
        logger.error(f"Erro ao listar scans: {e}", exc_info=True)
        console.print(f"[red]❌ Erro ao listar scans: {e}[/red]")
        raise typer.Exit(code=1)
    finally:
        db.close()


@app.command()
def stats():
    """
    Exibe estatísticas gerais de vulnerabilidades.
    
    Exemplo:
        python -m app.main stats
    """
    db = SessionLocal()
    try:
        vuln_repo = VulnerabilityRepository(db)
        
        # Busca estatísticas por status
        total_open = vuln_repo.count_by_status("OPEN")
        total_reopened = vuln_repo.count_by_status("REOPENED")
        total_fixed = vuln_repo.count_by_status("FIXED")
        total_active = total_open + total_reopened
        total_all = total_open + total_reopened + total_fixed
        
        # Cria tabela de status
        table = Table(
            title="📊 Estatísticas de Vulnerabilidades por Status",
            show_header=True,
            header_style="bold cyan",
            show_lines=True
        )
        table.add_column("Status", style="cyan", width=30)
        table.add_column("Total", justify="right", style="magenta", width=15)
        table.add_column("Percentual", justify="right", style="yellow", width=15)
        
        table.add_row(
            "🔴 Abertas (OPEN)",
            str(total_open),
            f"{(total_open/total_all*100):.1f}%" if total_all > 0 else "0%"
        )
        table.add_row(
            "🟠 Reabertas (REOPENED)",
            str(total_reopened),
            f"{(total_reopened/total_all*100):.1f}%" if total_all > 0 else "0%"
        )
        table.add_row(
            "🟢 Corrigidas (FIXED)",
            str(total_fixed),
            f"{(total_fixed/total_all*100):.1f}%" if total_all > 0 else "0%"
        )
        table.add_row(
            "🔥 ATIVAS (OPEN + REOPENED)",
            str(total_active),
            f"{(total_active/total_all*100):.1f}%" if total_all > 0 else "0%",
            style="bold red"
        )
        
        console.print(table)
        
        # Estatísticas por criticidade (apenas ativas)
        table_risk = Table(
            title="📊 Vulnerabilidades Ativas por Criticidade",
            show_header=True,
            header_style="bold cyan",
            show_lines=True
        )
        table_risk.add_column("Criticidade", style="cyan", width=20)
        table_risk.add_column("Total", justify="right", style="magenta", width=15)
        table_risk.add_column("Percentual", justify="right", style="yellow", width=15)
        
        risk_data = []
        for risk in ["Critical", "High", "Medium", "Low", "Info"]:
            count = vuln_repo.count_active_by_risk(risk)
            risk_data.append((risk, count))
            
            # Define cor por criticidade
            if risk == "Critical":
                style = "bold red"
                icon = "🔴"
            elif risk == "High":
                style = "red"
                icon = "🟠"
            elif risk == "Medium":
                style = "yellow"
                icon = "🟡"
            elif risk == "Low":
                style = "blue"
                icon = "🔵"
            else:
                style = "dim"
                icon = "⚪"
            
            table_risk.add_row(
                f"{icon} {risk}",
                str(count),
                f"{(count/total_active*100):.1f}%" if total_active > 0 else "0%",
                style=style
            )
        
        console.print(table_risk)
        
        # Resumo geral
        console.print(f"\n[bold cyan]📈 Resumo Geral:[/bold cyan]")
        console.print(f"   • Total de vulnerabilidades no sistema: [bold]{total_all}[/bold]")
        console.print(f"   • Vulnerabilidades ativas: [bold red]{total_active}[/bold red]")
        console.print(f"   • Vulnerabilidades corrigidas: [bold green]{total_fixed}[/bold green]")
        
        if total_active > 0:
            critical_high = vuln_repo.count_active_by_risk("Critical") + vuln_repo.count_active_by_risk("High")
            console.print(f"   • [bold red]⚠️  Atenção: {critical_high} vulnerabilidades Críticas/Altas ativas![/bold red]")
        
    except Exception as e:
        logger.error(f"Erro ao buscar estatísticas: {e}", exc_info=True)
        console.print(f"[red]❌ Erro ao buscar estatísticas: {e}[/red]")
        raise typer.Exit(code=1)
    finally:
        db.close()


@app.command()
def version():
    """
    Exibe a versão do VulnManager.
    """
    console.print("[cyan]VulnManager v1.0.0[/cyan]")
    console.print("[dim]Sistema de Gestão de Vulnerabilidades - Nessus Scans[/dim]")


if __name__ == "__main__":
    app()