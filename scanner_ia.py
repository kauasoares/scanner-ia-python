import socket
import argparse
import datetime
import logging
import os
from dotenv import load_dotenv
from google import genai

# Carrega as variáveis do arquivo .env
load_dotenv()

# Configuração básica do logging
logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger()

# Tenta pegar a chave do arquivo .env
api_key = os.environ.get("GEMINI_API_KEY")
client = None

if api_key:
    try:
        # Inicializa o cliente com a NOVA biblioteca
        client = genai.Client(api_key=api_key)
    except Exception as e:
        logger.error(f"Erro ao configurar IA: {e}")
else:
    logger.warning("Chave GEMINI_API_KEY não encontrada no arquivo .env. A análise de IA será ignorada.")

# Sua lista completa de portas
ports = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 161, 194, 389, 443, 445, 514, 515, 587, 631,
    636, 666, 993, 995, 1080, 1433, 1521, 2049, 3306, 3389,
    5432, 5900, 6660, 8000, 8080, 8443, 8888, 9100, 9418, 9999,
    10000, 11211, 27017, 28015, 3306, 3389, 5432, 5900, 6660, 8000,
    8080, 8333, 8880, 9000, 9042, 9200, 9300, 9418, 11211, 27017,
    33060, 50070, 54321, 5984, 6379, 6666, 8008, 8081, 8333, 8880,
    9000, 9042, 9160, 10000, 11211, 27017, 28015, 33060, 50070, 54321,
    5601, 6379, 7077, 9042, 9160, 10000, 11211, 27017, 28015, 33060,
    50070, 54321, 5672, 6379, 9042, 9160, 10250, 10255, 2375, 3198,
    33060, 50070, 54321, 5672, 6379, 8080, 8123, 9042, 9160
]

def analisar_com_ia(porta, banner):
    """Envia o banner para o Gemini analisar potenciais vulnerabilidades."""
    if not client or banner == "Serviço sem banner":
        return "Análise de IA indisponível ou sem dados suficientes."
    
    prompt = f"Atue como um analista de cibersegurança. Encontrei a porta {porta} aberta com o seguinte banner: '{banner}'. Qual é o provável serviço rodando e quais são as vulnerabilidades mais comuns associadas a ele? Responda em no máximo 3 linhas."
    
    try:
        # Nova forma de chamar o modelo
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
        )
        return response.text.replace('\n', ' ').strip()
    except Exception as e:
        return f"Erro na IA: {e}"

def scan_ports(ip):
    """Escaneia as portas de um IP"""
    logger.info(f"Iniciando scan em: {ip}")
    
    for porta in ports:
        try:
            scan = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            scan.settimeout(1)
            resultado = scan.connect_ex((ip, porta))
        
            if resultado == 0:
                try:
                    banner = scan.recv(1024).decode('utf-8', errors='ignore').strip()
                    if not banner:
                         banner = "Serviço sem banner"
                except:
                    banner = "Serviço sem banner"
                
                # Chamada da IA
                analise_ia = analisar_com_ia(porta, banner)
                
                # Log no console
                logger.info(f"PORTA ABERTA: {ip}:{porta} - {banner}")
                logger.info(f"ANÁLISE IA: {analise_ia}")
                
                # Salva em arquivo
                with open('servicos_analisados.txt', 'a', encoding='utf-8') as file:
                    file.write(f"IP: {ip}\n")
                    file.write(f"PORTA: {porta}\n")
                    file.write(f"SERVIÇO: {banner}\n")
                    file.write(f"ANÁLISE IA: {analise_ia}\n")
                    file.write("-" * 50 + "\n")
                    
            scan.close()
        except Exception as e:
            pass

def main():
    parser = argparse.ArgumentParser(description='Scanner de portas com IA')
    parser.add_argument('--ip', required=True, help='IP para scan (ex: 127.0.0.1)')
    args = parser.parse_args()
    
    start_time = datetime.datetime.now()
    logger.info(f"Scan iniciado: {start_time} - Alvo: {args.ip}")
    
    scan_ports(args.ip)
    
    logger.info(f"Scan finalizado: {datetime.datetime.now()}")

if __name__ == '__main__':
    main()